import requests, argparse
from scanner.crawler import login_dvwa,get_forms
from scanner.detectors import detect_XSS,detect_sql
from scanner.reporter import save_report

def arg_parser():
    parser=argparse.ArgumentParser(description='The URL link to scan')
    parser.add_argument('url',nargs='+',type=str,help='The url link')
    parser.add_argument('--output',default='results/report.json',help='The path of output report')
    return parser.parse_args()

def group_findings(findings):
    grouped = {}

    for f in findings:
        key = (f["type"], f["target"])

        if key not in grouped:
            grouped[key] = {
                "type": f["type"],
                "target": f["target"],
                "payloads": [],
                "evidence": f["evidence"],
                "severity": f["severity"]
            }

        grouped[key]["payloads"].append(f["payload"])

    return list(grouped.values())

if __name__ == '__main__':
    args=arg_parser()   
    all_findings=[]
    for target_url in args.url:
        session=requests.Session()
        # login with session
        login_dvwa(session)

        # Get the forms
        forms=get_forms(session,target_url)


        for form in forms:
            xss_findings=detect_XSS(session,target_url,form)
            sql_findings=detect_sql(session,target_url,form)
            all_findings.extend(xss_findings)
            all_findings.extend(sql_findings)
        if all_findings:
            print('-'*40)
            print('!'*5,' Vulnerabilities Found ','!'*5)

            for finding in all_findings:
                print(f'Types: {finding["type"]}')
                print(f'Target: {finding["target"]}')
                print(f'Payload: {finding["payload"]}')
                print(f'Evidence: {finding["evidence"]}')
                print(f'Severity: {finding["severity"]}')
                print('-'*40)
        else:
            print('No vulnerability found')
    grouped = group_findings(all_findings)
    save_report(grouped,args.url,args.output)
