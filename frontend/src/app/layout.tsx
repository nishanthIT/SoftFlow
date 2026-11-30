import type {Metadata} from 'next';
import './globals.css';
import {Providers} from '@/components/providers';
import {Shell} from '@/components/shell';
import {AuthBoundary} from '@/components/auth';
export const metadata:Metadata={title:'Security Scan — Security Operations & Asset Intelligence',description:'Security operations, machine and domain ownership, team discovery and evidence-led EXE, MSI and BAT analysis.'};
export default function RootLayout({children}:{children:React.ReactNode}){return <html lang="en"><body><Providers><AuthBoundary><Shell>{children}</Shell></AuthBoundary></Providers></body></html>}
