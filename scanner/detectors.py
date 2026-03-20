import requests
from scanner.payloads import XSS_PAYLOADS

# XSS Injection detect
def detect_XSS(session,url,form):
    action=form.get('action')
    method=form.get('method','get').upper()

    if action =='#' or action is None:
        target_url=url
    else:
        target_url=requests.compat.urljoin(url,action)

    # Get inputs
    inputs = form.find_all('input')
    findings=[]

    for injection in XSS_PAYLOADS:
        data={}
        for input_tag in inputs:

            name=input_tag.get('name')
            input_type=input_tag.get('type','text')
            input_value=input_tag.get('value')

            # print(name,input_type,input_value)
            if name is None:
                continue

            if input_type in ['hidden','submit']:
                data[name]=input_value
            else:
                data[name]=injection

            # Check the Get/POST method
        if method=='POST':
            response=session.post(target_url,data=data)
        else:
            response=session.get(target_url,params=data)

        if injection in response.text:
            finding={
                'type':'Reflected XSS',
                'target':target_url,
                'payload': injection,
                'evidence':'Payload reflected in response body',
                'severity':'Medium'
            }

            findings.append(finding)

    return findings