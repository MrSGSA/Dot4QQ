"""Selected host files -> isolated result store; no arbitrary local paths."""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import logging
import re
import secrets
import socket
import ssl
import time
from urllib.parse import urlsplit,urlunsplit

from dot4qq_connect.common import Fault,digest,fields,identifier
from .artifacts import ArtifactStore
from .delivery import TextDeliveryQueue
from .result_formats import MAX_RESULT_BYTES,inferred_filename,result_mime,validate_result

RESULT_IMPORT='artifacts.results.import'
RESULT_EXPORT='artifacts.results.export'
RESULT_SCOPES=frozenset({RESULT_IMPORT,RESULT_EXPORT})
logger=logging.getLogger('dot4qq_results')


def download_origin(value):
    """Only protocol and hostname; never paths, queries, credentials or errors."""
    try:
        parts=urlsplit(value)
        scheme=parts.scheme if re.fullmatch(r'[a-z][a-z0-9+.-]{0,31}',parts.scheme) else None
        hostname=parts.hostname
        if hostname is not None and (len(hostname)>253 or not re.fullmatch(r'[a-z0-9.:-]+',hostname)):
            hostname=None
        return {'scheme':scheme,'hostname':hostname}
    except (TypeError,ValueError):
        return {'scheme':None,'hostname':None}


class ResultDownloadDenied(Fault):
    def __init__(self, value):
        super().__init__('result_download_host_denied',403)
        self.download_origin=download_origin(value)
        logger.warning('result_download_denied scheme=%s hostname=%s',
            self.download_origin['scheme'],self.download_origin['hostname'])


def file_reference(value):
    fields(value,{'download_url','file_id'},{'file_name','mime_type'})
    if (not isinstance(value['file_id'],str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}',value['file_id'])
            or not isinstance(value['download_url'],str) or not 1<=len(value['download_url'])<=8192
            or any(not isinstance(value[key],str) or len(value[key])>maximum
                for key,maximum in (('file_name',120),('mime_type',200)) if key in value)):
        raise Fault('invalid_result_file_reference')
    return value


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,address,timeout):
        super().__init__(host,443,timeout=timeout,context=ssl.create_default_context());self.address=address
    def connect(self):
        raw=socket.create_connection((self.address,443),timeout=self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise


class ResultDownloader:
    def __init__(self,hosts,*,allow_openai_regional_hosts=False):
        self.hosts=frozenset(hosts)
        self.allow_openai_regional_hosts=allow_openai_regional_hosts
        if not self.hosts or len(self.hosts)>8 or any(
                not isinstance(host,str) or len(host)>253 or '.' not in host or any(
                    not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',label)
                    for label in host.split('.')) for host in self.hosts):raise Fault('invalid_result_download_hosts')
        for host in self.hosts:
            try:ipaddress.ip_address(host)
            except ValueError:continue
            raise Fault('invalid_result_download_hosts')

    def url(self,value):
        try:p=urlsplit(value);port=p.port
        except (ValueError,TypeError):raise Fault('invalid_result_download_url') from None
        # Opt-in for the regional CDN family observed in real host file params.
        # This is deliberately narrower than *.oaiusercontent.com. All DNS,
        # pinned-address TLS, redirect and size checks in fetch() still apply.
        allowed=p.hostname in self.hosts or (self.allow_openai_regional_hosts and p.hostname
            and re.fullmatch(r'sdmntpr[a-z][a-z0-9]{0,31}\.oaiusercontent\.com',p.hostname))
        if (p.scheme!='https' or p.username or p.password or p.fragment or port not in (None,443)
                or not allowed or p.netloc not in (p.hostname,p.hostname+':443')
                or any(ord(c)<33 or ord(c)==127 for c in value) or '\\' in value):
            raise ResultDownloadDenied(value)
        return p.hostname,urlunsplit(('','',p.path or '/',p.query,''))

    def fetch(self,value):
        host,path=self.url(value);deadline=time.monotonic()+20
        try:
            addresses={item[4][0] for item in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
            if not addresses or any(not ipaddress.ip_address(address).is_global
                    or ipaddress.ip_address(address).is_multicast or ipaddress.ip_address(address).is_reserved
                    for address in addresses):
                raise Fault('result_download_address_denied',403)
            connection=_PinnedHTTPS(host,sorted(addresses)[0],timeout=5)
            try:
                connection.request('GET',path,headers={'Accept-Encoding':'identity','User-Agent':'Dot4QQ-result-import/1'})
                response=connection.getresponse()
                if response.status!=200:raise Fault('result_download_http_failed',502)
                encoding=response.getheader('Content-Encoding','identity').lower()
                if encoding!='identity':raise Fault('result_download_encoding_denied',415)
                length=response.getheader('Content-Length')
                if length is not None and (not length.isdecimal() or not 1<=int(length)<=MAX_RESULT_BYTES):
                    raise Fault('result_size_exceeded',413)
                raw=bytearray()
                while True:
                    remaining=deadline-time.monotonic()
                    if remaining<=0:raise Fault('result_download_timeout',504)
                    if connection.sock is not None:connection.sock.settimeout(min(5,remaining))
                    chunk=response.read(min(65536,MAX_RESULT_BYTES+1-len(raw)))
                    if not chunk:break
                    raw.extend(chunk)
                    if len(raw)>MAX_RESULT_BYTES:raise Fault('result_size_exceeded',413)
                if not raw or (length is not None and len(raw)!=int(length)):raise Fault('result_download_incomplete',502)
                return bytes(raw)
            finally:connection.close()
        except Fault:raise
        except (OSError,http.client.HTTPException,ValueError):
            # Never include the URL, query, headers or underlying exception text.
            raise Fault('result_download_unavailable',502) from None


class ResultStore(ArtifactStore):
    """Same durable schema in its OWN database, never read through text tools."""
    def __init__(self,*args,**kwargs):
        kwargs.setdefault('chat_quota',64*1024*1024);kwargs.setdefault('total_quota',128*1024*1024)
        super().__init__(*args,**kwargs)

    @staticmethod
    def _view(row):return ArtifactStore._view(row)|{'mime_type':result_mime(row['filename'])}

    def previous(self,principal,request_id,fingerprint):
        with self.db() as c:
            row=c.execute('SELECT * FROM artifact_drafts WHERE principal_id=? AND request_id=?',(principal,request_id)).fetchone()
            if row is None:return None
            if row['request_hash']!=fingerprint:raise Fault('result_import_conflict',409)
            info=c.execute('SELECT * FROM text_artifacts WHERE artifact_id=?',(row['artifact_id'],)).fetchone()
        if info is None or info['expires_at']<=self.clock():raise Fault('artifact_expired',410)
        if (info['binding_id'],info['binding_generation'])!=(self.binding_id,self.generation):raise Fault('artifact_export_binding_changed',403)
        return self._view(info)|{'replayed':True}

    def put_result(self,principal,chat_id,request_id,fingerprint,filename,raw):
        identifier(chat_id);identifier(request_id)
        try:validate_result(filename,raw)
        except ValueError as exc:raise Fault(str(exc),415) from None
        previous=self.previous(principal,request_id,fingerprint)
        if previous:return previous
        checksum=hashlib.sha256(raw).hexdigest();now=self.clock();aid='artifact_'+secrets.token_hex(16)
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT 1 FROM artifact_drafts WHERE principal_id=? AND request_id=?',(principal,request_id)).fetchone():
                # Another importer won. Retry the metadata lookup, never overwrite it.
                c.rollback();return self.previous(principal,request_id,fingerprint)
            count,total=c.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM text_artifacts').fetchone()
            chat_total=c.execute('SELECT COALESCE(SUM(bytes),0) FROM text_artifacts WHERE chat_id=?',(chat_id,)).fetchone()[0]
            if count>=512 or total+len(raw)>self.total_quota or chat_total+len(raw)>self.chat_quota:
                raise Fault('artifact_quota_exceeded',507)
            if c.execute('SELECT COUNT(*) FROM artifact_drafts').fetchone()[0]>=16384:
                raise Fault('artifact_draft_journal_full',507)
            c.execute('INSERT INTO text_artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (aid,chat_id,'draft_'+secrets.token_hex(16),fingerprint,fingerprint,filename,checksum,len(raw),
                    raw,now,now+7*86400,self.binding_id,self.generation))
            c.execute('INSERT INTO artifact_drafts VALUES(?,?,?,?)',(principal,request_id,fingerprint,aid))
            row=c.execute('SELECT * FROM text_artifacts WHERE artifact_id=?',(aid,)).fetchone()
        return self._view(row)|{'replayed':False}

    def read(self,*args,**kwargs):raise Fault('result_binary_read_not_exposed',403)

    def gc_results(self):
        """Drop expired payloads; uncertain sends and all delivery metadata stay."""
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            rows=c.execute('SELECT artifact_id FROM text_artifacts WHERE expires_at<=?',(self.clock(),)).fetchall()
            deleted=0
            for row in rows:
                exports=c.execute('SELECT e.state,j.expires_at FROM artifact_exports e LEFT JOIN artifact_export_jobs j '
                    'ON j.export_id=e.export_id WHERE e.artifact_id=?',(row['artifact_id'],)).fetchall()
                if any(item['state'] in ('sending','needs_review') or (item['state']!='sent'
                        and (item['expires_at'] is None or item['expires_at']>self.clock())) for item in exports):continue
                c.execute('DELETE FROM text_artifacts WHERE artifact_id=?',(row['artifact_id'],));deleted+=1
        return {'deleted':deleted}


class ResultDeliveryQueue(TextDeliveryQueue):
    required_scope=RESULT_EXPORT
    def validate_content(self,filename,raw):
        try:validate_result(filename,raw)
        except ValueError as exc:raise Fault(str(exc),415) from None
    def payload(self,*args):
        value=super().payload(*args)
        return value|{'mime_type':result_mime(value['filename']),'result_file':True}


FILE_INPUT={'type':'object','properties':{
    'download_url':{'type':'string','minLength':1,'maxLength':8192},
    'file_id':{'type':'string','minLength':1,'maxLength':200},
    'file_name':{'type':'string','maxLength':120},'mime_type':{'type':'string','maxLength':200}},
    'required':['download_url','file_id'],'additionalProperties':False}
RESULT_TOOL_SCOPES={'import_qq_result_file':RESULT_IMPORT,'send_qq_result_file':RESULT_EXPORT,'get_qq_result_export':RESULT_EXPORT}
RESULT_TOOLS=[]
for name,description in (
    ('import_qq_result_file','Import one actual host-selected/generated file via file params, at most 4 MiB: PNG, DOCX, PPTX, UTF-8 MD/TXT. Shares selected bytes with this QQ bridge. Requires current owner turn; never invent a download_url/file_id or pass sandbox paths. Reuse request_id after uncertainty. Does not send.'),
    ('send_qq_result_file','Queue one imported result file to the fixed owner QQ chat from the active turn. PNG is delivered as an image, other formats as files. One output per source across text/result paths. queued is not sent; query get_qq_result_export. Never resend needs_review.'),
    ('get_qq_result_export','Read only this chat/principal result delivery ledger. sent requires a native QQ message ID and does not mean the user opened it.')):
    props={'chat_id':{'type':'string','minLength':1,'maxLength':80}}
    if name=='get_qq_result_export':props['export_id']={'type':'string','pattern':'^export_[0-9a-f]{32}$'}
    else:
        props.update(request_id={'type':'string','pattern':'^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$'},
            turn_id={'type':'string','minLength':1,'maxLength':80})
        if name=='import_qq_result_file':props['file']=FILE_INPUT
        else:props['artifact_id']={'type':'string','pattern':'^artifact_[0-9a-f]{32}$'}
    item={'name':name,'description':description,'inputSchema':{'type':'object','properties':props,'required':list(props),'additionalProperties':False},
        'annotations':{'readOnlyHint':name=='get_qq_result_export','destructiveHint':False,'idempotentHint':True,'openWorldHint':name!='get_qq_result_export'}}
    if name=='import_qq_result_file':item['_meta']={'openai/fileParams':['file']}
    RESULT_TOOLS.append(item)
