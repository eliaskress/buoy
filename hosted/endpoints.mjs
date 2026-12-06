import {randomBytes,randomUUID} from "node:crypto";
import {resolveTxt} from "node:dns/promises";
import {isIP} from "node:net";
import {assessHost} from "../src/tls.mjs";
import {RequestError} from "../src/store.mjs";

export async function registerEndpoint(db,workspace,input,allowed,limit){
  const host=typeof input==="string"?input.toLowerCase():"";
  if(!Number.isSafeInteger(limit)||limit<1||limit>20)throw new RequestError(503,"Endpoint allowance is unconfigured.");
  if(!allowed.includes(host)||isIP(host)||host.length>240||!host.includes(".")||!host.split(".").every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)))throw new RequestError(422,"Select a pilot-approved hostname.");
  return db.transaction(async tx=>{
    await tx.query("SELECT id FROM workspaces WHERE id=$1 FOR UPDATE",[workspace]);
    let row=(await tx.query("SELECT * FROM signal_endpoints WHERE workspace=$1 AND hostname=$2",[workspace,host])).rows[0];
    if(!row){
      const {rows:[{n}]}=await tx.query("SELECT count(*)::int AS n FROM signal_endpoints WHERE workspace=$1",[workspace]);
      if(n>=limit)throw new RequestError(409,"Workspace endpoint limit reached.");
      row=(await tx.query("INSERT INTO signal_endpoints(id,workspace,hostname,proof) VALUES($1,$2,$3,$4) RETURNING *",[randomUUID(),workspace,host,randomBytes(24).toString("hex")])).rows[0];
    }
    return {id:row.id,hostname:host,record:"_buoy."+host,value:"buoy-verification="+row.proof};
  });
}
export async function checkDueEndpoint(db,active,allowed,resolve=resolveTxt,assess=assessHost){
  const lease=randomUUID();
  const {rows:[row]}=await db.query(`UPDATE signal_endpoints SET lease=$1,due=now()+interval '10 minutes' WHERE id=(
    SELECT id FROM signal_endpoints WHERE due<=now() ORDER BY due,id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING *`,[lease]);
  if(!row)return {checked:0};
  let observation=null,state="unverified";
  try{
    if(!allowed.includes(row.hostname) || !(await active(row.workspace)))state="suspended";
    else {
      const answers=await resolve("_buoy."+row.hostname);
      if(answers.some(parts=>parts.join("")==="buoy-verification="+row.proof)){
        observation=await assess(row.hostname,allowed);state="observed";
      }
    }
  }catch{state="check failed";}
  await db.query("UPDATE signal_endpoints SET state=$3,observation=$4,checked=now(),due=now()+interval '1 day',lease=NULL WHERE id=$1 AND lease=$2",[row.id,lease,state,observation?JSON.stringify(observation):null]);
  return {checked:1,state};
}
