import test from "node:test";
import assert from "node:assert/strict";
import {database,createWorkspace} from "../src/store.mjs";
import {migrate} from "../hosted/db.mjs";
import {registerEndpoint,checkDueEndpoint} from "../hosted/endpoints.mjs";
test("scheduled handshake requires current ownership proof, entitlement and host permission",async t=>{
 const db=await database();t.after(()=>db.close());await migrate(db);
 const org=await createWorkspace(db,"fixture"),allowed=["a.example.org","b.example.org"];
 const a=await registerEndpoint(db,org.id,allowed[0],allowed,1);
 await assert.rejects(registerEndpoint(db,org.id,allowed[1],allowed,1));
 let calls=0;
 const check=async(entitled,txt)=>{await db.exec("UPDATE signal_endpoints SET due=now()");return checkDueEndpoint(db,async()=>entitled,allowed,async()=>[[txt]],async()=>{calls++;return {protocol:"TLSv1.3"};});};
 assert.equal((await check(true,"other")).state,"unverified");assert.equal(calls,0);
 assert.equal((await check(false,a.value)).state,"suspended");assert.equal(calls,0);
 assert.equal((await check(true,a.value)).state,"observed");assert.equal(calls,1);
 assert.equal((await check(true,"removed")).state,"unverified");assert.equal(calls,1);
 assert.equal((await db.query("SELECT observation FROM signal_endpoints")).rows[0].observation,null);
});
