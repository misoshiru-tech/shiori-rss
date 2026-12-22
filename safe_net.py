"""外へ取りに行く通信の安全（2026-12-18〜）

is_safe_url() は取りに行く前に「宛先が家の中や PC 自身ではないか」を確かめる。
ただ、確かめた後に名前の引き直し（DNS）で宛先がすり替わると、すり抜けられてしまう。
ここでは、実際につなぐ瞬間に名前を引き、外のアドレスだと確かめたものだけにつなぐ。
https の証明書の確認は、元のサイト名のまま行われる（つなぐ先のアドレスだけを固定する）。

使い方: polite.session() が SafeAdapter を mount する。
"""
import ipaddress
import socket

from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError


def is_public_ip(ip):
    """家の中・PC 自身・特別な用途のアドレスなら False。"""
    if isinstance(ip, str):
        ip = ipaddress.ip_address(ip)
    # IPv6 に包んだ IPv4（::ffff:192.168.0.1 など）は中身で判断する
    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        ip = mapped
    # is_global だけを通す（Tailscale などの 100.64.0.0/10 は private ではないが global でもない）
    if not ip.is_global or ip.is_multicast:
        return False
    return not getattr(ip, 'is_site_local', False)   # 古い IPv6 の家の中の宛先（fec0::/10）


def resolve_public(host, port):
    """host を引いて、外のアドレスだけを返す。1つでも家の中のアドレスが混ざっていたら断る。"""
    host = host.strip('[]')
    try:
        ips = [ipaddress.ip_address(host)]
    except ValueError:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ips = []
        for info in infos:
            ip = ipaddress.ip_address(info[4][0].split('%')[0])
            if ip not in ips:
                ips.append(ip)
    if not ips or not all(is_public_ip(ip) for ip in ips):
        return []
    return [str(ip) for ip in ips]


class _PinnedMixin:
    """つなぐ瞬間に名前を引き、確かめた外のアドレスにつなぐ。"""

    def _new_conn(self):
        try:
            ips = resolve_public(self._dns_host, self.port)
        except OSError as e:
            raise NewConnectionError(self, f'名前を引けませんでした: {e}') from e
        if not ips:
            raise NewConnectionError(self, 'このアドレスにはつなげません（家の中・PC 自身の宛先）')
        original = self._dns_host
        last_error = None
        try:
            for ip in ips:
                self._dns_host = ip
                try:
                    return super()._new_conn()
                except NewConnectionError as e:
                    last_error = e
            raise last_error
        finally:
            self._dns_host = original


class _PinnedHTTPConnection(_PinnedMixin, HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedMixin, HTTPSConnection):
    pass


class _PinnedHTTPPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class SafeAdapter(HTTPAdapter):
    """家の中・PC 自身へはつながない HTTPAdapter。プロキシ経由の時は、名前を引くのはプロキシなので対象外。"""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {'http': _PinnedHTTPPool, 'https': _PinnedHTTPSPool}
