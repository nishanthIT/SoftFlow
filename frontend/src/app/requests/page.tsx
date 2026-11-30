import {Suspense} from 'react';
import {TeamRequests} from '@/components/team-requests';
export default function Page(){return <Suspense fallback={<p>Loading requests…</p>}><TeamRequests/></Suspense>}
