export type Principal={id:string;username:string;permissions:string[];is_superadmin:boolean;must_change_password:boolean;role_id?:string};
export function routePermissions(path:string):string[]|null{
  if(['/login','/change-password','/access-denied','/notifications','/runbook'].includes(path))return [];
  if(path==='/')return ['dashboard.view'];
  if(path.startsWith('/ownership/machines'))return ['machines.view'];
  if(path.startsWith('/ownership/domains'))return ['domains.view'];
  if(path.startsWith('/requests'))return ['requests.view'];
  if(/^\/analysis\/[^/]+\/report$/.test(path))return ['scan.view','scan.export'];
  if(path==='/cves')return ['cves.view'];
  if(path==='/cves/mine')return [];
  if(path.startsWith('/security-scan')||path.startsWith('/samples')||path.startsWith('/analysis'))return ['scan.view'];
  if(path==='/upload')return ['scan.view','scan.create','scan.execute'];
  if(path==='/ssl-checker')return ['ssl.view'];
  if(path==='/settings'||path==='/rules')return ['settings.view'];
  if(path==='/admin')return ['users.view'];
  if(path==='/roles')return ['roles.view'];
  if(path==='/audit')return ['audit.view'];
  return null;
}
export const allowed=(user:Principal|null|undefined,permissions:string[]|null)=>!!user&&permissions!==null&&permissions.every(p=>user.permissions.includes(p));

export function landingPath(user:Principal){return ['/','/ownership/machines','/ownership/domains','/requests','/security-scan','/ssl-checker','/admin','/roles','/audit','/cves','/notifications'].find(path=>allowed(user,routePermissions(path)))||'/notifications'}
