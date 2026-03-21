import requests
from scanner.payloads import XSS_PAYLOADS
from scanner.payloads import SQL_PAYLOADS

SQL_ERROR_PATTERNS = [
    "sql syntax",
    "mysql",
    "sqlite",
    "unclosed quotation mark",
    "syntax error",
    "database error",
    "warning: mysql",
    "supplied argument is not a valid mysql"
]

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


# Detect SQL Injection
def detect_sql(session,url,form):
    action=form.get('action')
    method=form.get('method','get').lower()

    if action == '#' or action is None:
        target_url=url
    else:
        target_url=requests.compat.urljoin(url,action)
    
    inputs=form.find_all('input')
    findings=[]

    for injection in SQL_PAYLOADS:
        data={}
        for input_tag in inputs:
            name=input_tag.get('name')
            input_type=input_tag.get('type')
            input_value=input_tag.get('value')

            if name is None:
                continue
            
            if input_type in ['hidden','submit']:
                data[name]=input_value
            else:
                data[name]=injection
            
        
        if method == 'POST':
            response=session.post(target_url,data=data)
        else:
            response=session.get(target_url,params=data)
        
        for error in SQL_ERROR_PATTERNS:
            if error in response.text.lower():
                finding={
                    'type':'SQL Injection',
                    'target':target_url,
                    'payload':injection,
                    'evidence':f'Detected error: {error}',
                    'severity':'High'
                }
                findings.append(finding)
    return findings