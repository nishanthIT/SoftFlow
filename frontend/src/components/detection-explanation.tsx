'use client';
import {human} from '@/lib/api';
import {JsonEvidence} from './common';

export function DetectionExplanation({data}:{data?:Record<string,any>}) {
  if(!data)return null;
  const assessment=data.assessment||{},security=data.risk_assessment||{};
  return <section className="panel evidence-panel detection-explanation">
    <h2>How AI Detection Works</h2>
    <p>{data.method}</p>
    <details><summary>Detection workflow and evidence</summary>
      <ol>{data.workflow?.map((step:string,index:number)=><li key={index}>{step}</li>)}</ol>
      <p>{data.evidence_separation}</p>
      <h3>AI usage: {human(assessment.status)}</h3>
      <p>{assessment.reasoning}</p>
      {assessment.confidence&&<p>AI usage evidence confidence: {human(assessment.confidence)}</p>}
      <p>{assessment.confidence_basis}</p>
      {assessment.indicators?.length>0&&<details><summary>Matched AI indicators ({assessment.indicators.length})</summary><JsonEvidence data={assessment.indicators}/></details>}
      <h3>Security classification: {human(security.classification)}</h3>
      <p>{security.reasoning}</p>
      {security.confidence&&<p>Security policy confidence: {human(security.confidence)}</p>}
      <p>{security.confidence_basis}</p>
      {security.reasons?.length>0&&<JsonEvidence data={security.reasons}/>}
      <p>{data.limitations}</p>
    </details>
  </section>;
}
