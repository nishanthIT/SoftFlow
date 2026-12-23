export const csrfToken=()=>typeof document==='undefined'?'':decodeURIComponent(document.cookie.split('; ').find(c=>c.startsWith('security_csrf='))?.split('=').slice(1).join('=')||'');
export async function api<T=any>(path:string,init?:RequestInit):Promise<T>{
 const headers=new Headers(init?.headers);if(init?.method&&!['GET','HEAD'].includes(init.method))headers.set('X-CSRF-Token',csrfToken());
 const r=await fetch(path,{...init,headers});
 if(!r.ok){if(r.status===401&&typeof window!=='undefined'&&!path.startsWith('/api/auth/'))window.location.assign('/login');const d=await r.json().catch(()=>({detail:'Service unavailable'}));throw Object.assign(new Error(typeof d.detail==='string'?d.detail:`Request failed (${r.status})`),{status:r.status});} return r.status===204?undefined as T:r.json();
}
export const send=(path:string,method:string,data?:unknown)=>api(path,{method,headers:data===undefined?undefined:{'Content-Type':'application/json'},body:data===undefined?undefined:JSON.stringify(data)});
export type Engine={name:string;status:string;reason?:string;data:Record<string,any>;started_at?:string;completed_at?:string};
export type Sample={id:string;binary_status?:string;binary_expires_at?:string;uploaded_at?:string;filename:string;size:number;sha256:string;sha1:string;md5:string;created_at:string;expires_at?:string;latest_analysis_id?:string;status?:string;verdict?:string};
export type Approval={recommendation:string;analysis_status:string;reasons:string[];findings:unknown[];coverage_gaps:unknown[];criteria:Record<string,unknown>;limitations:string[]};
export type Analysis={detection_explanation?:Record<string,any>;software_identity?:Record<string,any>;approval?:Approval;decisions?:{id:string;created_at:string;data:{decision:string;reason:string}}[];id:string;status:string;expires_at:string;cleanup_pending?:boolean;final_status?:string;progress:number;sample:Sample;engines:Engine[];created_at:string;completed_at?:string};
export const labels:Record<string,string>={'validation':'File validation','hashing':'File hashing','static':'Static analysis','vulnerabilities':'Software vulnerabilities','yara':'YARA rules','virustotal':'VirusTotal','hybrid-analysis':'Hybrid Analysis','sandbox':'Cuckoo Sandbox','behavior':'Behavior analysis','network':'Network analysis','dns':'DNS analysis','ai':'AI / LLM detection','correlation':'Evidence correlation','verdict':'Security verdict','report':'Final report'};
export const human=(s?:string)=>['MANUAL_REVIEW','INCONCLUSIVE'].includes(s||'')?'Partial':s?s.replaceAll('_',' ').toLowerCase().replace(/^./,c=>c.toUpperCase()):'Pending';
export const date=(s:string)=>new Date(s).toLocaleString(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
export const size=(n:number)=>n>=1073741824?`${(n/1073741824).toFixed(2)} GiB`:n>=1048576?`${(n/1048576).toFixed(1)} MiB`:`${(n/1024).toFixed(1)} KiB`;
