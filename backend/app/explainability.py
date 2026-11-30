"""Describe the implemented rules and recorded evidence, never generate a verdict."""

def explain(engines):
    from .public_results import security_state
    rows = {row['name']: row for row in engines}
    def completed(name):
        row = rows.get(name, {})
        return row.get('data', {}) if row.get('status') == 'COMPLETED' else {}
    ai, verdict = completed('ai'), completed('verdict')
    status = ai.get('status', 'PARTIAL')
    if status in ('INCONCLUSIVE', 'MANUAL_REVIEW'): status = 'PARTIAL'
    reasoning = {
        'DETECTED': 'A configured inference endpoint or local inference API call was observed in sandbox telemetry.',
        'SUSPECTED': 'A runtime connection or DNS lookup matched a configured AI provider; an inference call was not established.',
        'STATIC_INDICATOR_ONLY': 'Only embedded provider, SDK or model-file markers were found; execution was not established.',
        'NOT_OBSERVED': 'Static and network checks completed without matching configured AI signatures. This does not rule out AI usage.',
    }.get(status, 'Evidence is insufficient to determine AI usage; this is a partial assessment.')
    return {
        'title': 'How AI Detection Works',
        'method': 'Deterministic signature matching detects AI/LLM usage independently of malware risk. No generative AI model is called and no AI-generated malware assessment is produced.',
        'workflow': [
            'Validate the file format, compute hashes, inspect static strings and format-specific metadata, and match installed YARA rules without executing the file on the host.',
            'Retrieve antivirus and available sandbox findings by hash from VirusTotal and Hybrid Analysis. File submission requires administrator enablement and explicit consent.',
            'When an isolated sandbox is configured, normalize its process, API, DNS and network observations. Missing telemetry remains missing.',
            'Compare static strings with configured provider domains, SDK names and model-file markers. Compare sandbox DNS/HTTP hosts and endpoint paths with provider signatures; check captured OrtRun, llama_decode and TF_SessionRun calls and local inference endpoints.',
            'Apply the security policy separately: antivirus detection counts, conflicting YARA/sandbox findings and required evidence coverage determine the risk classification. AI usage alone does not increase malware risk.',
        ],
        'assessment': {'status': status, 'reasoning': reasoning, 'confidence': ai.get('confidence'),
                       'confidence_basis': 'HIGH for an observed inference endpoint or API call, MEDIUM for a provider connection or DNS lookup, LOW otherwise. These are rule-based evidence levels, not calibrated probabilities or proof of model output.',
                       'indicators': ai.get('indicators', []), 'providers': ai.get('providers', [])},
        'risk_assessment': {'classification': security_state(verdict.get('security')), 'reasoning': verdict.get('explanation', 'The security verdict is pending or evidence is partial.'),
                     'reasons': verdict.get('reasons', []), 'confidence': verdict.get('confidence'),
                     'confidence_basis': 'Security confidence reflects the deterministic policy and evidence coverage, not a model probability.'},
        'evidence_separation': 'Antivirus detections are vendor findings. VirusTotal, Hybrid Analysis and local sandbox observations retain their sources. The AI usage rules consume local static and local sandbox evidence; external behavior is shown separately and contributes to security review, not to AI usage confirmation.',
        'limitations': ai.get('limitations') or 'Static markers and DNS do not prove inference. Encrypted traffic, unsupported runtimes, missing sandbox data and bounded static inspection limit visibility. No model names, prompts or responses are inferred.',
    }
