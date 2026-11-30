"""Human-readable PDF from the same persisted evidence as the JSON export."""
from io import BytesIO
import json
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, LongTable, TableStyle


def render(report):
    from .public_results import document, security_state
    report = document(report)
    output = BytesIO(); styles = getSampleStyleSheet(); story = []
    styles['BodyText'].fontSize = 9; styles['BodyText'].leading = 13
    styles['BodyText'].splitLongWords = True
    def p(value, style='BodyText'):
        # Untrusted filenames, metadata and source descriptions are plain text;
        # never pass ReportLab XML, images or external fetch instructions through.
        value = str(value).replace('\x00', '')
        return Paragraph(escape(value).replace('\n','<br/>'), styles[style])
    def add(value, style='BodyText'): story.append(p(value, style))
    def section(title): story.extend([Spacer(1,12),p(title,'Heading2')])
    def table(headers, rows, widths=None):
        if not rows:return
        content=[[p(c) for c in headers]]+[[p(c) for c in row] for row in rows]
        item=LongTable(content,colWidths=widths,repeatRows=1,hAlign='LEFT')
        item.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#e8edf3')),
            ('VALIGN',(0,0),(-1,-1),'TOP'),('LINEBELOW',(0,0),(-1,0),0.5,colors.HexColor('#8996aa')),
            ('LEFTPADDING',(0,0),(-1,-1),6),('RIGHTPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6)]))
        story.append(item)
    def short(value, limit=1500):
        text=value if isinstance(value,str) else json.dumps(value,ensure_ascii=False,default=str)
        return text if len(text)<=limit else text[:limit]+'… [full evidence in JSON]'
    engines={e['name']:e for e in report.get('engines',[])}
    data=lambda name:engines.get(name,{}).get('data',{})
    vulnerability=report.get('vulnerability_assessment',{}); identity=vulnerability.get('identity',{})
    sample=report.get('sample',{}); verdict=report.get('verdict',{})
    add('Security Scan | Software analysis','Title')
    add(report.get('final_status',report.get('status','UNKNOWN')),'Heading2')
    add('Analysis '+report['analysis_id']+' · Generated '+str(report.get('generated_at','')))
    table(['File','Value'],[['Name',short(sample.get('filename',''),300)],['SHA-256',sample.get('sha256','')],
        ['Size',str(sample.get('size',''))+' bytes'],['Format',data('validation').get('format') or data('static').get('format') or 'Not recorded'],['Software',str(identity.get('name') or 'Unidentified')],
        ['Publisher / version',str(identity.get('vendor') or 'Unknown')+' / '+str(identity.get('version') or 'Unknown')],
        ['Architecture',identity.get('architecture') or data('static').get('architecture','Unknown')]], [105,410])
    section('Assessment')
    state=security_state(verdict.get('security'))
    styles.add(styles['Heading2'].clone('Verdict'))
    styles['Verdict'].textColor=colors.HexColor({'LEGITIMATE':'#15803d','MALICIOUS':'#b91c1c'}.get(state,'#b45309'))
    add('Malware assessment: '+state.replace('_',' ').title(),'Verdict')
    if verdict.get('detection_count') is not None:add('Reported antivirus detections: '+str(verdict['detection_count']))
    if verdict.get('explanation'):add(verdict['explanation'])
    if verdict.get('overall_risk'):add('Overall risk: '+verdict['overall_risk'].replace('_',' '))
    approval=report.get('approval',{})
    add('Recommendation: '+approval.get('recommendation','REVIEW_REQUIRED'))
    for reason in approval.get('reasons',[]):add(reason)
    if vulnerability: add('Vulnerability assessment: '+vulnerability['status'])
    if vulnerability.get('conclusion'):add(vulnerability['conclusion'])
    if identity.get('source'):add('Identity source: '+identity['source'])
    if vulnerability.get('reason'):add(vulnerability['reason'])
    section('Analysis coverage')
    table(['Component','Status'],[[step['stage'],step['status']+(': '+short(step['error'],400) if step.get('error') else '')] for step in report.get('steps',[])],[110,405])
    for source in vulnerability.get('providers',[]):
        add(short(source))
    inspected = data('static')
    if inspected.get('limitations'):
        section('Static inspection scope')
        add(inspected['limitations'])
        add('Inspected bytes: '+str(inspected.get('strings_scanned_bytes', 'Not recorded')))
        if inspected.get('strings_truncated'): add('Static inspection was limited; uninspected content may contain additional indicators.')
        for field in ('urls', 'ips', 'registry_paths', 'shell_strings'):
            if inspected.get(field): add('Static '+field+' (not runtime observations): '+short(inspected[field]))
    if engines.get('virustotal', {}).get('status') == 'COMPLETED':
        vt = data('virustotal')
        section('VirusTotal antivirus vendor detections')
        add('Analysis date (Unix time): '+str(vt.get('analysis_date') or 'Not provided'))
        add('Vendor statistics: '+short(vt.get('stats', {})))
        table(['Vendor', 'Classification', 'Detection'],
              [[name, value.get('category', 'Not provided'), value.get('result') or 'No detection name']
               for name, value in vt.get('engines', {}).items() if isinstance(value, dict)], [140, 110, 265])
        section('VirusTotal behavioral summary')
        behavior = vt.get('behavioral', {})
        if not behavior: add('Behavior was not collected for this report.')
        if behavior.get('message'): add(behavior['message'])
        for state in behavior.get('access', []):
            add(state['endpoint']+': '+state['status']+' — '+state['message'])
            if state.get('retry_after_seconds') is not None: add('Retry after '+str(state['retry_after_seconds'])+' seconds.')
        if behavior.get('limitations'): add(behavior['limitations'])
        for category in behavior.get('categories', {}).values():
            add(category['title'], 'Heading3')
            entries = category['entries']
            if not entries: add('Not reported by the provider; absence of evidence is not evidence of safety.')
            for entry in entries[:100]:
                add(entry['source']+' · '+entry['field']+': '+short(entry['value']))
            if len(entries)>100: add(f'{len(entries)-100} additional entries are included in the JSON export.')
    if engines.get('hybrid-analysis', {}).get('status') == 'COMPLETED':
        section('Hybrid Analysis findings')
        ha = data('hybrid-analysis')
        for key in ('verdict', 'threat_score', 'malware_family', 'processes', 'domains', 'hosts', 'signatures', 'mitre_attcks', 'dropped_files'):
            if ha.get(key) is not None: add(key+': '+short(ha[key]))
    explanation = report.get('detection_explanation', {})
    section('How AI Detection Works')
    add(explanation.get('method', ''))
    for step in explanation.get('workflow', []): add(step)
    ai = explanation.get('assessment', {})
    add('AI usage assessment: '+ai.get('status', 'PARTIAL'))
    add(ai.get('reasoning', ''))
    if ai.get('confidence'): add('AI usage evidence confidence: '+ai['confidence'])
    add(ai.get('confidence_basis', ''))
    add(explanation.get('evidence_separation', ''))
    for indicator in ai.get('indicators', [])[:100]: add(short(indicator))
    if len(ai.get('indicators', []))>100: add('Additional AI indicators are included in the JSON export.')
    security = explanation.get('risk_assessment', {})
    if security.get('confidence'): add('Security policy confidence: '+security['confidence'])
    add(security.get('confidence_basis', ''))
    for reason in verdict.get('reasons', []): add(short(reason))
    add(explanation.get('limitations', ''))
    findings=vulnerability.get('findings',[])
    if findings:
        section('Published vulnerabilities')
        for finding in findings:
            add(finding['id']+' · '+finding.get('classification','UNKNOWN'),'Heading3')
            cvss=finding.get('cvss',{})
            add('Severity: '+str(cvss.get('severity') or 'Unspecified')+' · CVSS: '+str(cvss.get('score') if cvss.get('score') is not None else 'Unspecified')+
                ' · CISA KEV: '+('Yes' if finding.get('cisa_kev') else 'No' if finding.get('cisa_kev') is False else 'Not verified'))
            add(short(finding.get('description','')))
            for evidence in finding.get('version_evidence',[]):add('Version evidence: '+short(evidence,900))
            if finding.get('fixed_versions'):add('Published fixed versions: '+', '.join(finding['fixed_versions']))
            if finding.get('remediation'):add(finding['remediation'])
            for ref in finding.get('references',[]):
                add(('Public exploit reference (not executed): ' if ref.get('public_exploit_reference') else 'Source: ')+str(ref.get('url','')))
    for name,title in [('behavior','Behavioral observations'),('network','Network observations'),('dns','DNS observations')]:
        observed=data(name)
        rows=observed.get('events',[]) if name!='dns' else observed.get('queries',[])+observed.get('responses',[])
        if engines.get(name,{}).get('status')!='COMPLETED':continue
        section(title)
        if name in ('network','dns'):
            add('Monitoring: '+observed.get('monitoring_status','OPERATIONAL')+' · '+observed.get('traffic_status','')+' · Policy: '+observed.get('network_policy','unknown'))
        if not rows:add('Monitoring completed; no events were observed in this capture.')
        for event in rows[:100]:add(short(event,700))
        if len(rows)>100:add(f'{len(rows)-100} additional observations are included in the JSON export.')
    artifacts=data('sandbox').get('artifacts',{})
    if artifacts.get('files'):
        section('Captured artifacts')
        for item in artifacts.get('files',[]):add(item['name']+' · '+str(item['size'])+' bytes · SHA-256 '+item['sha256'])
    section('Scope and retention')
    add('Files, reports and analysis history expire 7 days after creation. Running analyses are protected until execution finishes.')
    for limitation in report.get('limitations',[]):add(limitation)
    def footer(canvas, doc):
        canvas.saveState();canvas.setFont('Helvetica',8);canvas.setFillColor(colors.HexColor('#536276'))
        canvas.drawString(40,24,'Security Scan · '+report['analysis_id']);canvas.drawRightString(A4[0]-40,24,str(doc.page));canvas.restoreState()
    SimpleDocTemplate(output,pagesize=A4,rightMargin=40,leftMargin=40,topMargin=35,bottomMargin=40,
                      title='Security Scan software analysis',author='Security Scan').build(story,onFirstPage=footer,onLaterPages=footer)
    return output.getvalue()
