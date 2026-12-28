'use client';
import {createContext,useContext,useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {usePathname} from 'next/navigation';
import Link from 'next/link';
import {Shield,LogOut} from 'lucide-react';
import {api,send,csrfToken} from '@/lib/api';
import {Principal,allowed,routePermissions,landingPath} from '@/lib/access';
import {Button} from './ui/button';
import {ErrorBox,Loading} from './common';

const AuthContext=createContext<{user:Principal|null;can:(permission:string)=>boolean}>({user:null,can:()=>false});
export const useAuth=()=>useContext(AuthContext);
export function Can({permission,children}:{permission:string;children:React.ReactNode}){return useAuth().can(permission)?<>{children}</>:null}
export function AuthBoundary({children}:{children:React.ReactNode}){
 const path=usePathname();const q=useQuery({queryKey:['session'],queryFn:()=>api<{user:Principal}>('/api/auth/session'),retry:false,refetchInterval:path.startsWith('/cves')?15000:60000,refetchOnWindowFocus:path.startsWith('/cves')||path==='/',enabled:path!=='/login'});
 if(path==='/login')return <>{children}</>;
 if(q.isPending)return <Loading/>;
 if(q.isError||!q.data)return <LoginPage/>;
 const user=q.data.user;
 if(user.must_change_password&&path!=='/change-password')return <AuthContext.Provider value={{user,can:()=>false}}><PasswordPage/></AuthContext.Provider>;
 const can=(permission:string)=>user.permissions.includes(permission);
 return <AuthContext.Provider value={{user,can}}>{allowed(user,routePermissions(path))?children:<div className="auth-page"><h1>Access restricted</h1><p>Your account does not have permission to view this module.</p>{path==='/cves'?<Link href="/cves/mine">My Assigned CVEs</Link>:<a href="/notifications">Open notifications</a>}<Logout/></div>}</AuthContext.Provider>;
}
export function LoginPage(){
 const [username,setUsername]=useState(''),[password,setPassword]=useState(''),[error,setError]=useState<Error|null>(null),[busy,setBusy]=useState(false);
 const client=useQueryClient();
 async function submit(e:React.FormEvent){e.preventDefault();setBusy(true);setError(null);try{const result=await send('/api/auth/login','POST',{username,password});setPassword('');if(csrfToken()!==result.csrf_token)throw new Error('Your browser did not accept the session cookie. Use HTTPS, or localhost for local access.');client.clear();client.setQueryData(['session'],result);window.location.assign(result.user.must_change_password?'/change-password':landingPath(result.user))}catch(e){setError(e as Error)}finally{setBusy(false)}}
 return <div className="auth-page"><form onSubmit={submit} className="panel platform-form"><Shield size={32}/><h1>Security Operations</h1><p>Sign in with your administrator-created account.</p><label>Username<input autoComplete="username" value={username} onChange={e=>setUsername(e.target.value)} required maxLength={128}/></label><label>Password<input type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)} required maxLength={256}/></label><ErrorBox error={error}/><Button disabled={busy}>{busy?'Signing in…':'Sign in'}</Button><small>Accounts are provisioned by administrators. Public registration is disabled.</small></form></div>;
}
export function PasswordPage(){
 const {user}=useAuth();
 const [current,setCurrent]=useState(''),[password,setPassword]=useState(''),[confirm,setConfirm]=useState(''),[error,setError]=useState<Error|null>(null),[busy,setBusy]=useState(false);
 const client=useQueryClient();
 async function submit(e:React.FormEvent){e.preventDefault();if(password!==confirm){setError(new Error('Passwords do not match'));return}setBusy(true);setError(null);try{const result=await send('/api/auth/password','POST',{current_password:current,new_password:password});client.clear();client.setQueryData(['session'],result);window.location.assign(landingPath(result.user))}catch(e){setError(e as Error)}finally{setBusy(false)}}
 if(user?.is_superadmin)return <div className="auth-page"><section className="panel platform-form"><h1>Superadmin password</h1><p>Your password is managed by SUPER_ADMIN_PASSWORD in the server’s .env file. Update it there and restart the app to change it.</p><Button asChild><Link href="/">Return to dashboard</Link></Button></section><Logout/></div>;
 return <div className="auth-page"><form onSubmit={submit} className="panel platform-form"><h1>Change your password</h1><p>Initial passwords must be changed before using the platform. Changing a password revokes other sessions.</p><label>Current password<input type="password" autoComplete="current-password" value={current} onChange={e=>setCurrent(e.target.value)} required/></label><label>New password<input type="password" autoComplete="new-password" minLength={12} maxLength={256} value={password} onChange={e=>setPassword(e.target.value)} required/></label><label>Confirm new password<input type="password" autoComplete="new-password" value={confirm} onChange={e=>setConfirm(e.target.value)} required/></label><ErrorBox error={error}/><Button disabled={busy}>Save password</Button></form><Logout/></div>;
}
export function Logout(){const client=useQueryClient();const [error,setError]=useState<Error|null>(null);return <><Button variant="ghost" onClick={async()=>{try{await send('/api/auth/logout','POST');client.clear();window.location.assign('/login')}catch(e){setError(e as Error)}}}><LogOut size={15}/>Sign out</Button><ErrorBox error={error}/></>}
