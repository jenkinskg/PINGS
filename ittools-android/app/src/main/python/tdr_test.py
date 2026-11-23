"""Cisco IOS/IOS-XE copper TDR targets, parsing, and sequential execution."""
import re
from channel_member_view_v711 import split_members

PREFIXES={'fa':'Fa','fastethernet':'Fa','gi':'Gi','gigabitethernet':'Gi',
          'te':'Te','tengigabitethernet':'Te','tw':'Tw','twogigabitethernet':'Tw',
          'fi':'Fi','fivegigabitethernet':'Fi'}

def interface(value):
    m=re.fullmatch(r'([A-Za-z]+)(\d+(?:/\d+){1,2})',str(value).strip())
    if not m or m[1].lower() not in PREFIXES:
        raise ValueError('Use a physical Ethernet port, e.g. Gi1/0/1 or Te2/0/42.')
    return PREFIXES[m[1].lower()]+m[2]

def port_range(text):
    ports=[]
    for part in text.split(','):
        ends=part.strip().split('-')
        if len(ends)==1: ports.append(interface(ends[0]))
        elif len(ends)==2:
            start=interface(ends[0]);prefix,first=start.rsplit('/',1)
            end=ends[1].strip()
            end=prefix+'/'+end if end.isdigit() else interface(end)
            ep,last=end.rsplit('/',1)
            if prefix!=ep or int(last)<int(first):raise ValueError('Ranges must stay on one interface type / stack member / module, in ascending order.')
            if int(last)-int(first)>511:raise ValueError('Maximum 512 ports per run.')
            ports.extend(prefix+'/'+str(n) for n in range(int(first),int(last)+1))
        else:raise ValueError('Invalid port range.')
    ports=list(dict.fromkeys(ports))
    if not ports or len(ports)>512:raise ValueError('Choose 1–512 physical ports.')
    return ports

def channel_ports(rows):
    ports=[]
    for row in rows:
        if not re.fullmatch(r'(?:Po|Port-channel)\d+',str(row.get('channel','')),re.I):continue
        ports.extend(interface(p) for p,_ in split_members(row.get('members','')))
    ports=list(dict.fromkeys(ports))
    if not ports:raise ValueError('No port-channel members found. Run Switch Utils > CHANNELS first.')
    if len(ports)>512:raise ValueError('Maximum 512 ports per run.')
    return ports

ERROR=re.compile(r'invalid input|not supported|unsupported|not allowed|not available|cannot|can not|failed|error|not enabled|incomplete command|ambiguous command|timed out|truncated',re.I)
PAIR=re.compile(r'\bPair\s+([A-D])\s+(.+?)\s+(Pair\s+[A-D]|N/A|Unknown|--)\s+(.+?)\s*$',re.I)

def pairs(output):
    result=[]
    for line in output.splitlines():
        m=PAIR.search(line)
        if m:result.append({'pair':m[1].upper(),'length':m[2].strip(),'remote':m[3],'status':m[4].strip()})
    return result

def run(session,ports,cancel,emit,wait_seconds=5,poll_seconds=30):
    """Never shuts ports or changes configuration. One physical port at a time."""
    for port in ports:
        if cancel.is_set():break
        raw=[]
        try:
            start=session.tdr_command(port,False);raw.append(start)
            if ERROR.search(start):raise ValueError(start.strip())
            if not re.search(r'TDR test started|Link state may be affected|test can take',start,re.I):
                raise ValueError('Switch did not acknowledge a new TDR test; prior results were not used.')
            if cancel.wait(wait_seconds):break
            rows=[]
            for attempt in range(poll_seconds//2+1):
                output=session.tdr_command(port,True);raw.append(output)
                if ERROR.search(output):raise ValueError(output.strip())
                rows=pairs(output)
                pending=re.search(r'not completed|in progress|not run|not performed',output,re.I)
                if len(rows)==4 and not pending:break
                if attempt==poll_seconds//2:raise ValueError('TDR did not return four completed pair results within the timeout.')
                if cancel.wait(2):break
            if cancel.is_set():break
            emit(port,rows,'\n'.join(raw),'')
        except Exception as exc:
            emit(port,[], '\n'.join(raw),str(exc))

def discover_ports(output):
    """All physical ports plus link-up targets from current switch status."""
    from switch_manager_v3 import parse_interface_status
    if ERROR.search(output):raise ValueError('Cannot discover switch ports: '+output.strip())
    all_ports=[];active=[]
    for row in parse_interface_status(output):
        try:port=interface(row['port'])
        except ValueError:continue
        if port not in all_ports:all_ports.append(port)
        if row['status'] in ('connected','up') and port not in active:active.append(port)
    if not all_ports:raise ValueError('Switch returned no recognizable physical Ethernet ports. Choose a manual range or check raw interface status.')
    if len(all_ports)>512:raise ValueError('Discovery found more than 512 physical ports. Choose a manual range.')
    return all_ports,active

def verdict(rows,error=''):
    """Only four distinct Normal pairs pass. Test errors never imply cable health."""
    by_pair={r['pair']:r for r in rows if r.get('pair') in 'ABCD' and len(r.get('pair',''))==1}
    bad=[f"Pair {p}: {r.get('status','Unknown')}"+
         (f" ({r['length']})" if r.get('length') and r['length']!='N/A' else '')
         for p,r in sorted(by_pair.items()) if r.get('status','').strip().lower()!='normal']
    if error:
        return 'ERROR','Test error: '+str(error)+('; Pair results: '+'; '.join(bad) if bad else '')
    missing=[p for p in 'ABCD' if p not in by_pair]
    if missing:
        return 'ERROR','Incomplete results; missing '+', '.join('Pair '+p for p in missing)+('. '+'; '.join(bad) if bad else '')
    if any(re.search(r'not completed|in progress|not run|not performed|unknown',r.get('status',''),re.I) for r in by_pair.values()):
        return 'ERROR','Incomplete/unknown pair results: '+'; '.join(bad)
    if bad:return 'FAIL','; '.join(bad)
    return 'PASS','Pairs A, B, C and D: Normal'
