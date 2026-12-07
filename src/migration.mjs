import {readiness} from "./readiness.mjs";
const verified="2026-12-04";
export const runtimes=[
 {language:"js",role:"both",name:"Node.js Web Crypto",version:"24.7.0 added ML-DSA and ML-KEM to Web Crypto. Verify the selected Node build and peer support.",source:"https://nodejs.org/download/release/v24.15.0/docs/api/webcrypto.html"},
 {language:"py",role:"both",name:"Python cryptography",version:"48.0.0 supports ML-DSA and ML-KEM with OpenSSL 3.5.0 or later. Check the linked backend.",source:"https://cryptography.io/en/48.0.0/changelog/"},
 {language:"go",role:"agreement",name:"Go crypto/mlkem",version:"Go 1.24 includes ML-KEM-768 and ML-KEM-1024. Confirm protocol integration separately.",source:"https://go.dev/doc/go1.24#crypto/mlkem"}
];
export function migrationBacklog(report){
  const {groups}=readiness(report);
  return ["classical signature","classical key agreement","classical public-key encryption"].flatMap(group=>(groups[group]??[]).map(f=>{
    const signing=group==="classical signature", encryption=group==="classical public-key encryption";
    const mobileJs=["expo-crypto","react-native-quick-crypto"].includes(f.library);
    const lang=mobileJs?"react-native":/\.[cm]?[jt]sx?$/i.test(f.file)?"js":f.file.split(".").at(-1).toLowerCase();
    return {finding:f.id,file:f.file,line:f.line,operation:f.purpose,group,verified,
      milestone:signing?"Identify signers and all verifiers. Test key distribution, signature size and rollback with a peer.":encryption?"Document ciphertext lifetime and the wire format. Design and review an encapsulation and authenticated encryption protocol before migration.":"Identify peers and confidentiality lifetime. Test a protocol-supported key exchange and measure compatibility.",
      candidate:signing?"ML-DSA":"ML-KEM",standard:signing?"https://csrc.nist.gov/pubs/fips/204/final":"https://csrc.nist.gov/pubs/fips/203/final",
      runtimeOptions:runtimes.filter(r=>r.language===lang && (r.role==="both" || !signing)),owner:null,status:"needs triage"};
  }));
}
