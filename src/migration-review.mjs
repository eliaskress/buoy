import {createHash} from "node:crypto";
import {openSync,closeSync,mkdirSync,linkSync,writeFileSync,unlinkSync,fsyncSync} from "node:fs";
import {join} from "node:path";
import {randomUUID} from "node:crypto";

const digest=raw=>createHash("sha256").update(raw).digest("hex");
// Atomic immutable files allow overlapping writers without erasing earlier decisions.
export function recordMigration(raw,dir,{finding,owner,status,reason},clock=new Date()){
  const inv=JSON.parse(raw);
  if(!inv.findings.some(f=>f.id===finding) || !/^[a-f0-9]{64}$/.test(finding))throw Error("Finding must appear in the supplied snapshot.");
  if(!["planned","in-progress","exception","verified"].includes(status) || typeof owner!=="string" || !owner.trim() || owner.length>120 || typeof reason!=="string" || !reason.trim() || reason.length>1200)throw Error("Supply a status, owner and reason.");
  mkdirSync(dir,{recursive:true,mode:0o700});
  const id=randomUUID(),filename=join(dir,id+".json"),temp=join(dir,id+".tmp");
  const event={id,finding,snapshotSha256:digest(raw),owner:owner.trim(),status,reason:reason.trim(),at:clock.toISOString()};
  const fd=openSync(temp,"wx",0o600);
  try{writeFileSync(fd,JSON.stringify(event,null,2));fsyncSync(fd);}finally{closeSync(fd);}
  try{linkSync(temp,filename);}finally{unlinkSync(temp);}
  return event;
}
