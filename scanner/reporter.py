import json,os
from collections import Counter

def save_report(findings, target_url, output_path='results/report.json'):
    # Create the directory if not exist
    os.makedirs(os.path.dirname(output_path),exist_ok=True)

    vulnerability_type_counts=Counter()
    vulnerability_payload_counts=Counter()
    vulnerability_severity_counts=Counter()

    for vulnerability in findings:
        vulnerability_type_counts[vulnerability.get('type', 'Unknown')] += 1
        vulnerability_payload_counts[vulnerability.get('payload', 'Unknown')] += 1
        vulnerability_severity_counts[vulnerability.get('severity', 'Unknown')] += 1

    most_common_type = vulnerability_type_counts.most_common(1)
    most_common_payload = vulnerability_payload_counts.most_common(1)
    most_common_severity = vulnerability_severity_counts.most_common(1)

    max_v = most_common_type[0] if most_common_type else ('None', 0)
    max_p = most_common_payload[0] if most_common_payload else ('None', 0)
    max_s = most_common_severity[0] if most_common_severity else ('None', 0)

    report={
        'Target':target_url,
        'Summary':{
            'Total issues found':len(findings),
            'Most frequent vulnerability type': f'{max_v[0]} appears {max_v[1]} times',
            'Most frequent detected payload':f'{max_p[0]} appears {max_p[1]} times',
            'Most frequent severity': f'{max_s[0]} appears {max_s[1]} times'
        },
        'Findings':findings
    }

    with open(output_path, 'w') as f:
        json.dump(report,f,indent=4)

    print(f'Scan finished. The report is saved to {output_path}')
