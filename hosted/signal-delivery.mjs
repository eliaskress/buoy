import {createHash,randomUUID} from "node:crypto";

// Freeze recipient groups before contacting the mail provider. Retried groups
// keep their idempotency key; a later opt-out removes that monitor's queued rows.
export async function deliverSignal(db,active,send,env) {
  await db.transaction(async tx=>{
    const {rows}=await tx.query(`SELECT q.id,m.workspace,m.recipient FROM monitor_mail q JOIN monitors m ON m.id=q.monitor
      JOIN monitor_advisory_settings s ON s.monitor=m.id
      WHERE q.event LIKE 'advisory/signal/%' AND q.sent IS NULL AND q.digest_group IS NULL AND q.retry_after<=now()
      ORDER BY q.created,q.id LIMIT 100 FOR UPDATE OF q SKIP LOCKED`);
    const groups=new Map();
    for(const row of rows){
      const key=JSON.stringify([row.workspace,row.recipient]);
      const group=groups.get(key)??{id:randomUUID(),count:0};
      if(group.count>=10){group.id=randomUUID();group.count=0;}
      group.count++;groups.set(key,group);
      await tx.query("UPDATE monitor_mail SET digest_group=$2 WHERE id=$1",[row.id,group.id]);
    }
  });
  const groups=(await db.query(`SELECT digest_group FROM monitor_mail WHERE digest_group IS NOT NULL
    AND sent IS NULL AND retry_after<=now() GROUP BY digest_group ORDER BY min(created),digest_group LIMIT 10`)).rows;
  let processed=0,failed=0;
  for(const {digest_group:group} of groups){
    const {rows}=await db.query(`SELECT q.id,q.body,m.workspace,m.recipient FROM monitor_mail q JOIN monitors m ON m.id=q.monitor
      JOIN monitor_advisory_settings s ON s.monitor=m.id WHERE q.digest_group=$1 AND q.sent IS NULL ORDER BY q.id`,[group]);
    if(!rows.length) continue;
    const {workspace,recipient}=rows[0];
    try {
      if(rows.some(r=>r.workspace!==workspace || r.recipient!==recipient)) throw Error("Inconsistent delivery group");
      if(await active(workspace)){
        if(!env.RESEND_API_KEY || !env.BUOY_MAIL_FROM)throw Error("Mail unconfigured");
        const key=createHash("sha256").update(JSON.stringify([group,recipient,rows.map(r=>r.id)])).digest("hex");
        const result=await send("https://api.resend.com/emails",{method:"POST",redirect:"error",signal:AbortSignal.timeout(8000),headers:{authorization:"Bearer "+env.RESEND_API_KEY,"content-type":"application/json","idempotency-key":key},
          body:JSON.stringify({from:env.BUOY_MAIL_FROM,to:[recipient],subject:"Buoy · cryptographic guidance for your repositories",text:rows.map(r=>r.body).join("\n\n——\n\n")})});
        if(!result.ok) throw Error("Delivery failed");
      }
      await db.query("UPDATE monitor_mail SET sent=now() WHERE digest_group=$1 AND sent IS NULL",[group]);processed+=rows.length;
    }catch{
      await db.query("UPDATE monitor_mail SET retry_after=now()+interval '15 minutes' WHERE digest_group=$1 AND sent IS NULL",[group]);failed+=rows.length;
    }
  }
  return {processed,failed};
}
