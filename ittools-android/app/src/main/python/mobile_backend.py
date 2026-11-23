"""Native Android bridge to the v8.8 switch engines. No Tk or external server."""
import concurrent.futures
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from tcp_port_scanner import parse_targets,parse_ports,run_scan
from tdr_names import labels_for_switch,label_for_port
from tdr_test import port_range,channel_ports,discover_ports,run as run_tdr,verdict,pairs

ROOT=None;BRIDGE=None;STOP=threading.Event()
STATE={'ping':{},'ping_targets':[],'port_targets':[],'port_open':[],'channels':[],'channel_host':'','devices':{},'device_macs':{}}

def init(root,bridge):
    global ROOT,BRIDGE
    ROOT=Path(root);ROOT.mkdir(parents=True,exist_ok=True);BRIDGE=bridge
    try:
        stored=json.loads((ROOT/'lists.json').read_text())
        STATE.update({k:stored[k] for k in STATE if k in stored})
    except (OSError,ValueError):pass

def event(kind,data):
    if BRIDGE is not None:BRIDGE.post(json.dumps({'kind':kind,'data':data},default=str))

def stop():STOP.set()

def approve(host,fingerprint):
    return bool(BRIDGE.approve(str(host),str(fingerprint)))

def session(settings,host=None):
    from switch_manager_v3 import AuthorizedCiscoSession
    from legacy_ssh_kex import APPROVAL_FILENAME
    host=host or settings.get('host','').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,253}',host):raise ValueError('Enter a valid switch IP/hostname.')
    if not settings.get('user') or not settings.get('password'):raise ValueError('Enter switch username and password.')
    proto=settings.get('protocol','SSH');port=int(settings.get('port',22))
    if proto=='Telnet' and not settings.get('allowCleartext'):raise ValueError('Enable the Telnet clear-text acknowledgement first.')
    return AuthorizedCiscoSession(host,settings['user'],settings['password'],approve,ROOT/'ssh_known_hosts',settings.get('secret',''),
        confirm_legacy=lambda h,a:approve(h,'Legacy key exchange approval: '+a),legacy_approvals=ROOT/APPROVAL_FILENAME,
        tcp_port=port,protocol=proto)

def ping(ip):
    try:
        p=subprocess.run(['/system/bin/ping','-c','1','-W','1',ip],capture_output=True,text=True,timeout=3)
        match=re.search(r'time[=<](\d+(?:\.\d+)?)',p.stdout)
        return p.returncode==0,float(match[1]) if match else None
    except (OSError,subprocess.TimeoutExpired) as exc:raise RuntimeError('Android ping unavailable: '+str(exc))

def targets(source,text=''):
    if source=='Ping responding':return [ip for ip,r in STATE['ping'].items() if r['online']]
    if source=='Ping all':return STATE['ping_targets'][:]
    if source=='Port open':return STATE['port_open'][:]
    if source=='Port all':return STATE['port_targets'][:]
    try:return parse_targets(text)
    except ValueError:
        from port_scanner_import import load_scanner_ips
        path=ROOT/'targets_import.txt';path.write_text(text,encoding='utf-8')
        return load_scanner_ips(path)

def save(name,data):
    path=ROOT/name;path.write_text(data,encoding='utf-8');return str(path)

def dispatch(payload):
    STOP.clear();request=json.loads(payload);action=request['action'];s=request.get('settings',{});v=request.get('values',{})
    try:
        if action=='ping':
            ips=targets('Manual',v.get('targets',''));STATE['ping_targets']=ips
            interval=max(5,int(v.get('interval',30)));previous={ip:dict(r) for ip,r in STATE['ping'].items()}
            while not STOP.is_set():
                with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                    futures={pool.submit(ping,ip):ip for ip in ips}
                    for f in concurrent.futures.as_completed(futures):
                        if STOP.is_set():break
                        ip=futures[f];online,ms=f.result();old=STATE['ping'].get(ip,{})
                        r={'ip':ip,'online':online,'ms':ms,'bounces':old.get('bounces',0)+int(old.get('online') is True and not online)}
                        STATE['ping'][ip]=r;event('ping',r)
                event('compare',{'new':[ip for ip in ips if STATE['ping'].get(ip,{}).get('online') and not previous.get(ip,{}).get('online')],
                    'missing':[ip for ip in ips if previous.get(ip,{}).get('online') and not STATE['ping'].get(ip,{}).get('online')]})
                if not v.get('repeat') or STOP.wait(interval):break
            event('report',json.dumps(STATE['ping'],indent=2));return
        if action=='ports':
            ips=targets(v.get('source','Manual'),v.get('targets',''))
            if not ips:raise ValueError('Selected list is empty.')
            STATE['port_targets']=ips;STATE['port_open']=[]
            def found(host,port,ms):
                if host not in STATE['port_open']:STATE['port_open'].append(host)
                event('open',{'ip':host,'name':STATE['devices'].get(host,{}).get('name','Unknown'),'port':port,'ms':ms})
            result=run_scan(ips,parse_ports(v.get('ports','22,80,443')),workers=48,cancel=STOP,on_open=found)
            event('report',json.dumps(result,indent=2));return
        if action=='devices':
            import csv,io
            path=ROOT/'device_import.csv';path.write_text(v.get('text',''),encoding='utf-8')
            from port_scanner_import import load_scanner_names
            from device_inventory_v710 import read_devices
            names=load_scanner_names(path)
            STATE['devices']={ip:{'name':name} for ip,name in names.items()}
            records,_=read_devices(path)
            STATE['device_macs']=records
            event('report',f"Loaded {len(STATE['devices'])} device names (name,ip,mac).");return
        if action in ('dns','tcp'):
            host=v.get('target','')
            if action=='dns':result=sorted({a[4][0] for a in socket.getaddrinfo(host,None)})
            else:
                with socket.create_connection((host,int(v.get('port',22))),timeout=3):result='OPEN'
            event('report',json.dumps(result));return
        if action=='trace':
            host=v.get('target','')
            ipaddress.ip_address(host)
            lines=[]
            for ttl in range(1,26):
                if STOP.is_set():break
                p=subprocess.run(['/system/bin/ping','-n','-c','1','-W','1','-t',str(ttl),host],capture_output=True,text=True,timeout=4)
                lines.append(f'Hop {ttl}\n{p.stdout}{p.stderr}');event('log',lines[-1])
                if p.returncode==0:break
            event('report','\n'.join(lines));return
        if action=='mac':
            from mac_finder import locate_macs,save_report_bundle,parse_router_ips,parse_mac_targets
            data=locate_macs(parse_router_ips(v.get('routers','')),parse_mac_targets(v.get('macs','')),lambda host:session(s,host),
                follow_neighbors=True,stop=STOP,progress=lambda msg:event('log',msg))
            bundle=save_report_bundle(data,ROOT/'mac_reports');event('report',json.dumps(data,indent=2,default=str));return
        if action=='batch':
            from switch_manager_v3 import execute_capture
            ips=targets(v.get('source','Manual'),v.get('targets',''))
            if not ips:raise ValueError('Batch list is empty.')
            folder=ROOT/('batch_'+dt.datetime.now().strftime('%Y%m%d_%H%M%S'));records=[]
            for host in ips:
                if STOP.is_set():break
                try:
                    with session(s,host) as conn:
                        path,_=execute_capture(conn,host,folder,progress=lambda i,n,c:event('log',f'{host}: {c}'))
                    record={'host':host,'status':'OK','file':str(path)}
                except Exception as exc:record={'host':host,'status':'ERROR','error':str(exc)}
                records.append(record);event('batch',record)
            event('report',json.dumps(records,indent=2));return
        with session(s) as conn:
            conn.set_paging(0)
            if action=='tdr':
                mode=v.get('source','All active');ips=[]
                if mode=='All active':
                    _,ports=discover_ports(conn.command('show interfaces status'))
                elif mode=='Channels':
                    if STATE['channel_host']!=s.get('host'):raise ValueError('Run Channels for this switch first.')
                    ports=channel_ports(STATE['channels'])
                else:ports=port_range(v.get('range',''))
                if not ports:raise ValueError('No active physical ports found.')
                if not approve(s.get('host'),f'TDR may interrupt traffic. Test {len(ports)} physical ports: '+', '.join(ports)):raise ValueError('TDR cancelled.')
                labels=labels_for_switch(STATE['channels'],s.get('host',''),STATE['channel_host'])
                results=[]
                def result(port,rows,raw,error):
                    if error and not rows:rows=list({r['pair']:r for r in pairs(raw)}.values())
                    status,detail=verdict(rows,error);r={'port':port,**label_for_port(labels,port),'result':status,'detail':detail,'pairs':rows,'raw':raw}
                    results.append(r);event('tdr',r)
                run_tdr(conn,ports,STOP,result)
                save('TDR_RESULTS.json',json.dumps(results,indent=2))
                import csv,io
                csvout=io.StringIO();writer=csv.writer(csvout)
                writer.writerow(['Port','Device Name','Port-channel','Name Basis','Result','Details'])
                for row in results:writer.writerow([row[k] for k in ('port','device_name','port_channel','name_basis','result','detail')])
                save('TDR_RESULTS.csv',csvout.getvalue());event('report',json.dumps(results,indent=2));return
            if action=='channels':
                from switch_manager_v3 import CHANNEL_COMMANDS,parse_etherchannel_summary,parse_mac_table,parse_portchannel_interface_macs,channel_mac_rows
                data={}
                for cmd in CHANNEL_COMMANDS:
                    if STOP.is_set():break
                    event('log',cmd);data[cmd]=conn.command(cmd,timeout=95)
                rows=channel_mac_rows(parse_etherchannel_summary(data.get('show etherchannel summary','')),
                    parse_mac_table(data.get('show mac address-table dynamic','')+'\n'+data.get('show mac address-table','')),
                    parse_portchannel_interface_macs(data.get('show interfaces port-channel','')))
                from device_inventory_v710 import enrich_rows
                rows=enrich_rows(rows,STATE.get('device_macs',{}))
                STATE['channels']=rows;STATE['channel_host']=s.get('host');event('channels',rows);event('report',json.dumps(rows,indent=2));return
            if action=='capture':
                from switch_manager_v3 import execute_capture
                path,raw=execute_capture(conn,s['host'],ROOT/'captures',progress=lambda i,n,c:event('log',c))
                event('report',path.read_text());return
            if action in ('backup','restore'):
                from config_transfer import transfer,save_audit
                if action=='restore' and not approve(s['host'],'RESTORE merges configuration into running-config and may interrupt access. Proceed?'):raise ValueError('Restore cancelled.')
                report=transfer(conn,s['host'],action=action,transport=v.get('transport','TFTP'),server=v.get('server',''),
                    filename=v.get('filename',''),backup_set='Both',allow_overwrite=bool(v.get('overwrite')),progress=lambda msg:event('log',msg))
                save_audit(report,ROOT/'config_transfers');event('report',json.dumps(report,indent=2,default=str));return
            commands={'port':['show interfaces '+v.get('interface','Gi1/0/1'),'show power inline '+v.get('interface','Gi1/0/1')],
                      'fiber':['show interfaces transceiver detail','show interfaces counters errors'],
                      'down':['show interfaces status','show interfaces counters errors'],
                      'arp':['show ip arp','show mac address-table','show interfaces status']}.get(action)
            if commands is None:raise ValueError('Unknown operation.')
            output=[]
            for cmd in commands:
                if STOP.is_set():break
                event('log',cmd);output.append('=== '+cmd+' ===\n'+conn.command(cmd,timeout=95))
            event('report','\n\n'.join(output))
    except Exception as exc:event('error',str(exc))
    finally:
        try:save('lists.json',json.dumps(STATE))
        except OSError:pass
        event('done','Stopped' if STOP.is_set() else 'Finished')


def bundle():
    import zipfile
    path=ROOT/'ITTools_Reports.zip'
    with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as out:
        for file in ROOT.rglob('*'):
            if file.is_file() and file!=path and file.name not in ('ssh_known_hosts','legacy_ssh_kex_approvals.json','lists.json'):
                out.write(file,file.relative_to(ROOT))
    return str(path)
