import {NextRequest,NextResponse} from 'next/server';
import {allowed,routePermissions} from './lib/access';

// Next may normalize request.url to localhost; preserve the actual browser Host.
// The destination path is fixed, and authority syntax cannot contain userinfo or a path.
function redirect(request:NextRequest,path:string){
 const host=request.headers.get('host')||request.nextUrl.host;
 if(!/^(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[0-9]{1,5})?$/i.test(host))return new NextResponse('Invalid host',{status:400});
 const proto=request.headers.get('x-forwarded-proto')==='https'?'https:':request.nextUrl.protocol;
 const response=NextResponse.redirect(new URL(path,proto+'//'+host));
 response.headers.set('Cache-Control','no-store');return response;
}
export async function middleware(request:NextRequest){
 const path=request.nextUrl.pathname;
 if(path==='/login')return NextResponse.next();
 try{
  const response=await fetch((process.env.API_INTERNAL_URL||'http://127.0.0.1:8100')+'/api/auth/session',{headers:{cookie:request.headers.get('cookie')||''},cache:'no-store',signal:AbortSignal.timeout(5000)});
  if(!response.ok)return redirect(request,'/login');
  const {user}=await response.json();
  if(user.must_change_password&&path!=='/change-password')return redirect(request,'/change-password');
  if(!allowed(user,routePermissions(path)))return redirect(request,'/access-denied');
  return NextResponse.next();
 }catch{return redirect(request,'/login')}
}
export const config={matcher:['/((?!api|health|_next/static|_next/image|favicon.ico).*)']};
