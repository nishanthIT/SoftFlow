import {GlobalCVEFeed} from '@/components/cve-feed';
import './feed.css';

export default async function Page({searchParams}:{searchParams:Promise<{remediated?:string}>}) {
  const remediated=(await searchParams).remediated==='true';
  return <GlobalCVEFeed key={String(remediated)} remediated={remediated}/>;
}
