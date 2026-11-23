"""Read-only Telnet transport for older Nortel/Avaya ERS 5520 NNCLI.

WARNING: Telnet sends usernames, passwords and switch output in cleartext.
Only use on authorized/trusted management networks.

No telnetlib dependency (removed in Python 3.13). No login credentials logged.
"""
from __future__ import annotations
import re
import socket
import time
from nortel_ers5520 import _ALLOWED
from switch_manager_v3 import scrub_terminal

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA = 1, 3
PROMPT = re.compile(r'(?m)(?:^|\n)\s*[A-Za-z0-9_.() /:-]{1,85}[>#]\s*$')
USER_PROMPT = re.compile(r'(?i)(?:^|[\r\n])\s*(?:(?:enter|please enter)\s+)?(?:user\s*name|username|login(?:\s+name)?)\s*:\s*$')
PASS_PROMPT = re.compile(r'(?i)(?:^|[\r\n])\s*(?:(?:enter|please enter)\s+)?(?:password|passcode|read[- ]only password|read[- ]write password)\s*:\s*$')
MORE = re.compile(r'(?i)(?:--\s*more\s*--|\bmore:\s*$|\bpress any key to continue\b)')
# Classic ERS 5500 BOSS 6.x displays a full-screen ANSI form. Both Username:
# and Password: labels may be on-screen simultaneously; the active field is
# identified by the status line "Enter Username:" / "Enter Password:".
# Search these status hints *before* generic line prompts.
FORM_USERNAME = re.compile(r'(?i)\benter\s+user\s*name\s*:\s*$|\benter\s+username\s*:\s*$')
FORM_PASSWORD = re.compile(r'(?i)\benter\s+password\s*:\s*$|\benter\s+passcode\s*:\s*$')


class TelnetDecoder:
    """Stream-oriented RFC 854 control byte filtering/negotiation."""
    def __init__(self):
        self.state='data'; self.verb=0;self.sb_escaped=False
    def feed(self,data:bytes) -> tuple[bytes,bytes]:
        out=bytearray();replies=bytearray()
        for ch in data:
            if self.state=='data':
                if ch==IAC:self.state='iac'
                elif ch!=0:out.append(ch)
            elif self.state=='iac':
                if ch==IAC:out.append(IAC);self.state='data'
                elif ch in (DO,DONT,WILL,WONT):self.verb=ch;self.state='option'
                elif ch==SB:self.state='subneg'
                else:self.state='data'
            elif self.state=='option':
                if self.verb==WILL:
                    replies.extend([IAC,DO if ch in (OPT_ECHO,OPT_SGA) else DONT,ch])
                elif self.verb==DO:
                    replies.extend([IAC,WONT,ch])
                self.state='data'
            elif self.state=='subneg':
                if ch==IAC:self.state='subneg_iac'
            elif self.state=='subneg_iac':
                if ch==SE:self.state='data'
                elif ch==IAC:self.state='subneg'
                else:self.state='subneg'
        return bytes(out),bytes(replies)

class SensitiveTelnetText:
    """Stream sanitizer that handles credentials split across socket packets.

    Only a suffix that could become the start of a secret is withheld. This
    keeps short login/menu prompts visible immediately while preventing a
    fragmented echoed password from entering the diagnostic transcript.
    """
    def __init__(self, *secrets):
        self.secrets=tuple(sorted({s for s in secrets if s},key=len,reverse=True))
        self.pending=''

    def feed(self, chunk: str) -> str:
        self.pending += chunk
        hold=0
        for secret in self.secrets:
            for n in range(1,min(len(secret),len(self.pending)+1)):
                if self.pending.endswith(secret[:n]):
                    hold=max(hold,n)
        ready=self.pending[:-hold] if hold else self.pending
        self.pending=self.pending[-hold:] if hold else ''
        for secret in self.secrets:
            ready=ready.replace(secret,'[REDACTED]')
        return ready

    def flush(self) -> str:
        result=self.pending
        self.pending=''
        for secret in self.secrets:
            result=result.replace(secret,'[REDACTED]')
        # A partially echoed secret remains sensitive even if the connection
        # closes before the switch sends the full string.
        if any(secret.startswith(result) for secret in self.secrets if result):
            return '[PARTIAL CREDENTIAL REDACTED]'
        return result

class NortelTelnetSession:
    """Telnet command session with narrow read-only command allowlist.

    Supports username+password and older password-only prompts, followed by
    the ERS Ctrl+Y welcome banner and Command Line Interface menu.
    """
    def __init__(self,host:str,username:str,password:str,port:int=23,enable_secret:str='',trace_callback=None):
        self.host=host;self.username=username;self.password=password
        self.port=int(port);self.enable_secret=enable_secret
        self.sock=None;self.decoder=TelnetDecoder();self.max_output=16*1024*1024
        self.authenticated=False
        self.trace_callback=trace_callback
        self._trace_filter=SensitiveTelnetText(password,enable_secret)
        if not 1<=self.port<=65535:raise ValueError('Invalid Telnet TCP port')

    def _trace(self,kind,message):
        if self.trace_callback:
            try:self.trace_callback(kind,message)
            except Exception:pass  # Diagnostics must not interrupt switch access.

    def _trace_received(self,content):
        safe=self._trace_filter.feed(content)
        if safe:self._trace('RX',safe)

    def flush_trace(self):
        safe=self._trace_filter.flush()
        if safe:self._trace('RX',safe)

    def __enter__(self):
        self._trace('SYSTEM',f'Connecting to {self.host}:{self.port} using Telnet (unencrypted).')
        try:
            try:self.sock=socket.create_connection((self.host,self.port),timeout=12)
            except socket.timeout as exc:raise TimeoutError(f'Telnet TCP {self.port} timed out; verify address, ACL and switch Telnet service.') from exc
            self._trace('SYSTEM','TCP connection established; waiting for Nortel banner/login.')
            self.sock.settimeout(0.35)
            self._login()
            return self
        except Exception:
            self.close();raise

    def _recv(self):
        try:data=self.sock.recv(131072)
        except socket.timeout:return None
        if data==b'':raise ConnectionError('Nortel Telnet connection was closed by switch.')
        clear,replies=self.decoder.feed(data)
        if replies:
            self.sock.sendall(replies)
            self._trace('TELNET',f'Negotiated terminal options ({len(replies)} reply bytes).')
        result=clear.decode('latin-1','replace')
        if result:self._trace_received(result)
        return result

    def _send(self,plaintext:str,secret=False,form=False):
        if '\r' in plaintext or '\n' in plaintext:raise ValueError('Line breaks not allowed in Telnet command or credential')
        self._trace('TX','[PASSWORD REDACTED] + Enter' if secret else
                    repr(plaintext)+' + Enter')
        self.sock.sendall(plaintext.encode('latin-1','replace')+(b'\r' if form else b'\r\n'))

    def _login(self):
        """Handle ERS 5500 banner -> Ctrl+Y -> menu -> C -> CLI.

        Firmware can ask for login credentials either before or after the
        banner. C is the documented Command Line Interface menu shortcut.
        Never send reporting commands until an NNCLI prompt is visible.
        """
        start=time.monotonic();text='';user_sent=False;pw_sent=False
        ctrl_y_sent=False;menu_c_sent=False;menu_enter_sent=False
        last_data=start;menu_action_time=None
        while time.monotonic()-start<45:
            chunk=self._recv()
            now=time.monotonic()
            if chunk:
                last_data=now
                text=(text+chunk)[-9000:]
                cleaned=scrub_terminal(text).replace('\r','\n')
                if re.search(r'(?i)incorrect password|login failed|access denied|authentication failed',cleaned):
                    raise PermissionError('Nortel Telnet authentication failed.')
                # The BOSS 6.x ANSI login form renders BOTH labels on the
                # same screen, with a final "Enter Username:" or "Enter
                # Password:" instruction. Do not mistake the inactive
                # Password field for a password prompt.
                active_user=bool(FORM_USERNAME.search(cleaned))
                active_pass=bool(FORM_PASSWORD.search(cleaned))
                # Ordinary line-mode terminals may supply a bare prompt.
                # Detect them only after checking the full-screen form.
                if not active_user and not active_pass:
                    active_user=bool(USER_PROMPT.search(cleaned))
                    active_pass=bool(PASS_PROMPT.search(cleaned))
                if active_user and not user_sent:
                    if not self.username:
                        raise PermissionError('Nortel requests a username; enter one in the Nortel tab.')
                    self._trace('SYSTEM','Username input field detected; entering configured username.')
                    self._send(self.username,form=bool(FORM_USERNAME.search(cleaned)));user_sent=True;text='';continue
                if active_pass and not pw_sent:
                    if not self.password:raise PermissionError('Nortel Telnet password is required.')
                    self._trace('SYSTEM','Password input field detected.')
                    self._send(self.password,secret=True,form=bool(FORM_PASSWORD.search(cleaned)));pw_sent=True;text='';continue
                # If the server repaints an already-answered field, leave it
                # alone until a new state appears; a single stale ANSI update
                # does not prove that the credentials were rejected.
                if PROMPT.search(cleaned):
                    # A recognized NNCLI prompt is the only accepted end state.
                    self.authenticated=bool(user_sent or pw_sent)
                    self._trace('SYSTEM','CLI prompt recognized. Login/menu navigation complete.')
                    return
                # The Ctrl+Y instruction takes priority over menu keywords in
                # banners that describe the Command Line Interface.
                if not ctrl_y_sent and re.search(r'(?i)ctrl\s*[-+]?\s*y|control\s*[-+]?\s*y|press.*to\s+(?:enter|display).*menu',cleaned):
                    self._trace('TX','Ctrl+Y (open Nortel menu)')
                    self.sock.sendall(b'\x19')
                    ctrl_y_sent=True;text='';continue
                # The menu may be ANSI-painted and need not have a numbered list.
                # ERS 5500 manuals document the 'C' CLI hotkey.
                if (not menu_c_sent and re.search(r'(?i)command\s+line\s+interface|(?:main\s+menu[\s\S]{0,2000}switch\s+configuration)',cleaned)):
                    self._trace('TX','C (select Command Line Interface)')
                    self.sock.sendall(b'c')
                    menu_c_sent=True;menu_action_time=now;text='';continue
            else:
                # Some firmware shows a static banner without mentioning Ctrl+Y.
                # Never send it while waiting at a username/password prompt.
                if (not ctrl_y_sent and not menu_c_sent and text and
                    now-last_data>=0.9 and not USER_PROMPT.search(scrub_terminal(text))
                    and not PASS_PROMPT.search(scrub_terminal(text))
                    and not FORM_USERNAME.search(scrub_terminal(text))
                    and not FORM_PASSWORD.search(scrub_terminal(text))):
                    self.sock.sendall(b'\x19')
                    ctrl_y_sent=True;text='';last_data=now;continue
                # 'C' generally opens CLI directly. If it only highlights the
                # menu entry, one Enter is required; do not walk menu blindly.
                if menu_c_sent and not menu_enter_sent and menu_action_time and now-menu_action_time>=1.3:
                    self._trace('TX','Enter (confirm menu selection)')
                    self.sock.sendall(b'\r')
                    menu_enter_sent=True;last_data=now;continue
                time.sleep(0.05)
        stage=('waiting for CLI after menu selection' if menu_c_sent else
               'waiting for CLI/menu after password' if pw_sent else
               'waiting for password prompt after username' if user_sent else
               'waiting for username form after Ctrl+Y' if ctrl_y_sent else
               'at Nortel login/banner')
        raise TimeoutError('Nortel Telnet did not reach a CLI prompt '+stage+
                           '. Confirm Ctrl+Y opens the menu and C selects Command Line Interface.')

    def command(self,command:str,timeout:int=55)->str:
        if command not in _ALLOWED and not re.fullmatch(
            r'show mac-address-table vid (?:[1-9][0-9]{0,3})|show lldp port (?:\d{1,2}/)?\d{1,2} neighbor detail', command):
            raise ValueError('Nortel command not in read-only allowlist')
        if not self.sock:raise RuntimeError('Telnet session not connected')
        self._send(command)
        chunks=[];size=0;started=time.monotonic();last=started;prompt_seen=False;pager_count=0
        while time.monotonic()-started<timeout:
            chunk=self._recv()
            if chunk:
                size+=len(chunk);last=time.monotonic();chunks.append(chunk)
                cleaned=scrub_terminal(''.join(chunks[-4:])).replace('\r','\n')
                if MORE.search(cleaned):
                    pager_count+=1
                    if pager_count>500:raise RuntimeError('Telnet pager loop; command aborted.')
                    self._trace('TX','Space (advance paged output)')
                    self.sock.sendall(b' ')
                    # Keep older history without stale pager token triggering again.
                    chunks[-1]=MORE.sub('',chunks[-1])
                if size>=self.max_output:
                    chunks.append('\n[WARNING: Report exceeded 16 MiB and was truncated.]\n');break
                prompt_seen=bool(PROMPT.search(cleaned))
            elif prompt_seen and time.monotonic()-last>=0.25:break
            else:time.sleep(0.05)
        else:chunks.append('\n[WARNING: Telnet command timed out; output may be incomplete.]\n')
        return scrub_terminal(''.join(chunks))

    def set_paging(self,length:int=0):
        if length not in (0,24):raise ValueError('Invalid pager length')
        return self.command(f'terminal length {length}',timeout=8)

    def close(self):
        self.flush_trace()
        if self.sock:
            try:self.sock.close()
            except OSError:pass
            self.sock=None
        self._trace('SYSTEM','Telnet connection closed.')

    def __exit__(self,*exc):self.close()
