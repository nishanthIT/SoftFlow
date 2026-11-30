'use client';
import {Badge,JsonEvidence} from './common';
import {human} from '@/lib/api';

export function VirusTotalBehavior({data}:{data?:Record<string,any>}) {
  return <div className="readable-evidence">
    <h3>VirusTotal behavioral summary</h3>
    {!data?<p>Behavior was not collected for this report.</p>:<>
      <Badge state={data.status}/>
      {data.message&&<p>{data.message}</p>}
      {data.access?.map((entry:any)=><p key={entry.endpoint}>
        <strong>{entry.endpoint==='behaviour_summary'?'Aggregated summary':'Sandbox reports'}: {human(entry.status)}</strong> · {entry.message}
        {entry.retry_after_seconds!=null&&<> Retry after {entry.retry_after_seconds} seconds.</>}
      </p>)}
      <p>{data.limitations}</p>
      {Object.entries(data.categories||{}).map(([key,category]:[string,any])=><details key={key}>
        <summary>{category.title} ({category.entries.length})</summary>
        {!category.entries.length?<p>Not reported by the provider. This does not establish absence of activity.</p>:
          category.entries.slice(0,100).map((entry:any,index:number)=><div className="ai-evidence" key={index}>
            <strong>{human(entry.field)}</strong><small>Source: {entry.source}</small>
            <JsonEvidence data={entry.value}/>
          </div>)}
        {category.entries.length>100&&<p>Showing 100 of {category.entries.length} entries. All retrieved evidence is included in the JSON export.</p>}
      </details>)}
    </>}
  </div>;
}
