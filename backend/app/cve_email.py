"""The analyst draft and both recipient clipboard formats share the same paragraphs and rows."""
from html import escape

from .cve_advisory import Advisory, UNKNOWN

TITLE = '1. Security Advisory'
SOP = ('https://ramboll-my.sharepoint.com/:w:/r/personal/ext-dhanalakshmi_pasupuleti_ramboll_com/'
       '_layouts/15/Doc.aspx?sourcedoc=%7B6C87686C-7D2B-43D3-B29C-406E080D9882%7D'
       '&file=Advisory_SOP.docx&action=default&mobileredirect=true')
REMINDER = '<Attach Advisory report and Affected assets list> FYR: '
BCC = 'Asset owners have been included in BCC for necessary action and remediation tracking.'
ATTACHMENTS = 'Please find the affected assets/domains and the detailed vulnerability report attached for your reference.'
REVIEW = ('Kindly review the attached report and verify whether any of your applications, servers, '
          'or services are using the affected product versions.')
NOTE = ('Note: If this asset/application is not under your scope, kindly help us identify the appropriate owner '
        'or support team for further follow-up.')


def rows(a: Advisory):
    return [
        ('Field', 'Details'),
        ('CVE ID', a.id),
        ('Vulnerability Name', a.name),
        ('CVSS Score & Severity', '\n'.join(a.scores)),
        ('Vulnerability Summary', a.summary),
        ('Attack Vector', f'{a.access}, Authentication {a.authentication}, User Interaction {a.interaction}'),
        ('Affected Products / Versions', a.by_product('affected')),
        ('Fixed Versions', a.by_product('fixed')),
        ('Exploited in the Wild', a.exploited),
        ('Patch Availability', a.patch),
        ('Patch / Mitigation', '\n'.join(f'{i}. {step}' for i, step in enumerate(a.steps, 1))),
        ('References', '\n'.join(f'{name} — {url}' for name, url in a.references)),
    ]


def plain_table(details):
    return '\n'.join(label + ' | ' + value.replace('\n', '\n' + ' ' * (len(label)+3)) for label, value in details)


def link(name, url):
    # Reference targets are validated HTTP(S) URLs. Feed data is always text.
    return f'<a style="color:#185f93" href="{escape(url)}" target="_blank" rel="noopener noreferrer">{escape(name)}</a>'


def rich_table(details, references):
    lines = ['<table style="border-collapse:collapse;width:100%;table-layout:fixed;font:inherit">']
    for i, (label, value) in enumerate(details):
        tag = 'td' if i else 'th'
        style = 'border:1px solid #85929e;padding:5px 8px;vertical-align:top;text-align:left;white-space:normal;overflow-wrap:anywhere;word-break:break-word'
        if not i:
            style += ';font-weight:bold'
        content = escape(value).replace('\n', '<br>')
        if label == 'References':
            content = '<br>'.join(escape(name) + ' — ' + link(url, url) for name, url in references)
        lines.append(f'<tr><{tag} style="{style};width:27%">{escape(label)}</{tag}>'
                     f'<{tag} style="{style};width:73%">{content}</{tag}></tr>')
    return ''.join([*lines, '</table>'])


def email(a: Advisory, easm: bool):
    subject = f'Security Advisory: {a.name} ({a.id})'
    details = rows(a)
    warnings = []
    if not a.impact:
        warnings.append('Impact is unknown. Verify the opening paragraph before sending.')
    if a.rejected:
        warnings.append('This CVE was rejected. Review the source record before using this draft.')
    if any(p.fixed == UNKNOWN for p in a.products):
        warnings.append('Some fixed versions are unknown. Check the vendor guidance before sending.')
    if easm:
        warnings.append('Confirm the asset owners are included in BCC before sending.')

    def body(rich=False, internal=False):
        def text(value):
            return escape(value) if rich else value

        def bold(value):
            return f'<strong>{text(value)}</strong>' if rich else value

        opening = (f'We have identified {bold(a.id)}, a {text(a.kind)} vulnerability affecting {bold(a.product)}. '
                   f'This vulnerability may allow an attacker to {text(a.impact or "have an unknown impact")} '
                   'and potentially compromise the affected system.')
        paragraphs = ['Hi Team,', opening, ATTACHMENTS]
        if internal:
            paragraphs.append(text(REMINDER) + (link('Advisory_SOP.docx', SOP) if rich else f'Advisory_SOP.docx ({SOP})'))
        paragraphs.append(bold('Vulnerability Details'))
        table = rich_table(details, a.references) if rich else plain_table(details)
        after = [REVIEW, 'If affected, please:']
        bullet = f'<ul style="list-style:disc;padding-left:24px"><li>{text(a.action)}</li></ul>' if rich else '- ' + a.action
        closing = [NOTE, *([BCC] if easm else []), 'Thanks &amp; Regards,<br>' + text(a.sender) if rich else 'Thanks & Regards,\n' + a.sender]
        if not rich:
            return '\n\n'.join([*paragraphs, table, *after, bullet, *closing])

        def paragraphs_html(lines):
            return ''.join(f'<p style="margin:12px 0;color:inherit">{line}</p>' for line in lines)
        return (paragraphs_html(paragraphs) + table + paragraphs_html(after) + bullet + paragraphs_html(closing))

    return dict(subject=subject, revision=a.revision, warnings=warnings, title=TITLE,
                preview=body(True, True), html=body(True), plain=body(),
                draft=f'{TITLE}\n\nSub Name: {subject}\n\n' + body(internal=True) + '\n')
