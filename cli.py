import requests, argparse
from scanner.crawler import login_dvwa,get_forms
from scanner.detectors import detect_XSS,detect_sql
from scanner.reporter import save_report

def arg_parser():
    parser=argparse.ArgumentParser(description='The URL link to scan')
    parser.add_argument('url',type=str,help='The url link')
    parser.add_argument('--output',default='results/report.json',help='The path of output report')
    return parser.parse_args()

if __name__ == '__main__':
    args=arg_parser()   
    target_url=args.url
    session=requests.Session()
    # login with session
    login_dvwa(session)

    # Get the forms
    forms=get_forms(session,target_url)

    all_findings=[]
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

    save_report(all_findings,args.url,args.output)


