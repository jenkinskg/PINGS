"""Windows-only shared switch login storage.

Credentials live in Windows Credential Manager, never in settings files, logs,
command line arguments or reports. The single record is intentionally NOT keyed
by switch IP: the user wants the same credentials for every switch.
"""
import json
import os

SERVICE = 'KeithsEthernetTools.SharedSwitchLogin'
ACCOUNT = 'all-switches'


class CredentialStorageError(RuntimeError):
    pass


class SharedSwitchCredentials:
    def __init__(self, backend=None, service=SERVICE, account=ACCOUNT):
        self.service=service
        self.account=account
        # An injected backend is used only by offline tests.
        if backend is not None:
            self._backend = backend
            return
        if os.name != 'nt':
            raise CredentialStorageError('Remember Login requires Windows Credential Manager.')
        try:
            import keyring
            from keyring.backends.Windows import WinVaultKeyring
            if not isinstance(keyring.get_keyring(), WinVaultKeyring):
                raise CredentialStorageError('Secure Windows Credential Manager backend is not active.')
        except CredentialStorageError:
            raise
        except Exception as exc:
            raise CredentialStorageError('Windows credential support missing. Install: py -3 -m pip install keyring') from exc
        self._backend = keyring

    def load(self):
        try:
            value = self._backend.get_password(self.service, self.account)
            if not value:
                return None
            data = json.loads(value)
            if not isinstance(data, dict) or not isinstance(data.get('username'), str) or not isinstance(data.get('password'), str):
                raise CredentialStorageError('Saved switch credentials are invalid. Use Forget Login to clear them.')
            return {field: data.get(field, '') for field in ('username', 'password', 'enable_secret')}
        except CredentialStorageError:
            raise
        except Exception as exc:
            raise CredentialStorageError('Unable to read saved switch credentials from Windows Credential Manager.') from exc

    def save(self, username, password, enable_secret=''):
        if not username.strip() or not password:
            raise CredentialStorageError('Username and password are required.')
        try:
            self._backend.set_password(self.service, self.account, json.dumps({
                'username': username.strip(), 'password': password, 'enable_secret': enable_secret,
            }))
        except Exception as exc:
            raise CredentialStorageError('Unable to save login to Windows Credential Manager.') from exc

    def forget(self):
        try:
            if self._backend.get_password(self.service, self.account) is not None:
                self._backend.delete_password(self.service, self.account)
        except Exception as exc:
            raise CredentialStorageError('Could not delete login from Windows Credential Manager.') from exc


class NortelSwitchCredentials(SharedSwitchCredentials):
    """A separate Nortel username/password, distinct from Cisco switches."""
    def __init__(self, backend=None):
        super().__init__(backend=backend, service="KeithsEthernetTools.Nortel5520Login", account="nortel-switches")
