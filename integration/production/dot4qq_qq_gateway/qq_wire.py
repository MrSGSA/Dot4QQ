# Dot4QQ-media-fix-v1
"""Narrow OneBot conversion and public QQ-CDN fetcher. Never interprets CQ text."""
from __future__ import annotations
import asyncio, base64, ipaddress, socket
from collections.abc import Mapping
from urllib.parse import urlsplit,urlunsplit
import aiohttp

MAX_BYTES=10*1024*1024
class PublicResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self,host,port=0,family=socket.AF_INET):
        infos=await asyncio.get_running_loop().getaddrinfo(host,port,type=socket.SOCK_STREAM)
        result=[]
        for fam,_,proto,_,addr in infos:
            if not ipaddress.ip_address(addr[0]).is_global:raise ValueError('Non-public media address rejected')
            result.append(dict(hostname=host,host=addr[0],port=port,family=fam,proto=proto,flags=0))
        return result
    async def close(self):pass

def media_url(raw):
    from .qq_media_fix import validated_media_url
    return validated_media_url(raw)


async def download_image(session, url):
    from .qq_media_fix import fetch_qq_image
    return await fetch_qq_image(session, url)


def raw_segments(event):
    raw = getattr(event.message_obj, 'raw_message', None)
    data = raw.get('message') if isinstance(raw, Mapping) else None
    if isinstance(data, list):
        # the message runtime may have already resolved `get_private_file_url` for a File
        # component while the original OneBot segment still lacks `url`.
        # Copy only the URL from the matching converted component; do not
        # mutate the raw event or read a container-local `file` path.
        converted = getattr(event.message_obj, 'message', []) or []
        pending = {
            'file': [c for c in converted if type(c).__name__.lower() == 'file'],
            'image': [c for c in converted if type(c).__name__.lower() == 'image'],
        }
        merged = []
        for seg in data[:64]:
            if not isinstance(seg, dict) or not isinstance(seg.get('data'), dict):
                merged.append(seg)
                continue
            typ = seg.get('type')
            d = seg['data']
            if typ in pending and pending[typ]:
                component = pending[typ].pop(0)
                component_url = getattr(component, 'url', None)
                if not d.get('url') and isinstance(component_url, str) and component_url:
                    # Matching file/image component order follows the original
                    # OneBot array; authenticity is checked at URL download.
                    seg = {'type': typ, 'data': {**d, 'url': component_url}}
            merged.append(seg)
        return merged
    # Private QQ file uploads may arrive as notice/offline_file rather than
    # a standard message/file segment.
    if (isinstance(raw, Mapping) and raw.get('post_type') == 'notice'
            and raw.get('notice_type') in ('offline_file', 'private_file')
            and isinstance(raw.get('file'), Mapping)):
        f = raw['file']
        return [{'type': 'file', 'data': {
            'file': str(f.get('name') or f.get('file_name') or f.get('file') or ''),
            'file_id': str(f.get('file_id') or f.get('id') or ''),
            'file_size': f.get('size') or f.get('file_size') or 0,
            'url': str(f.get('url') or ''),
        }}]
    result = []
    for c in getattr(event.message_obj, 'message', []) or []:
        typ = type(c).__name__.lower()
        if typ == 'plain':
            result.append({'type': 'text', 'data': {'text': str(getattr(c, 'text', ''))}})
        elif typ == 'face':
            result.append({'type': 'face', 'data': {'id': str(getattr(c, 'id', ''))}})
        elif typ == 'image':
            result.append({'type': 'image', 'data': {
                'url': getattr(c, 'url', None) or '',
                'file': getattr(c, 'file', None) or '',
            }})
        elif typ == 'file':
            result.append({'type': 'file', 'data': {
                'file': getattr(c, 'name', None) or getattr(c, 'file', None) or '',
                'url': getattr(c, 'url', None) or '',
                'file_id': getattr(c, 'file_id', None) or '',
            }})
        elif typ == 'reply':
            result.append({'type': 'reply', 'data': {'id': str(getattr(c, 'id', ''))}})
        else:
            result.append({'type': typ, 'data': {}})
    if not result and getattr(event, 'message_str', ''):
        result = [{'type': 'text', 'data': {'text': event.message_str}}]
    return result


def safe_raw(segments):
    from .qq_media_fix import safe_filename
    out = []
    for s in segments[:32]:
        if not isinstance(s, dict) or not isinstance(s.get('data'), dict):
            continue
        typ, d = s.get('type'), s['data']
        if typ == 'text':
            out.append({'type': 'text', 'data': {'text': str(d.get('text', ''))[:4000]}})
        elif typ in ('face', 'reply'):
            out.append({'type': typ, 'data': {'id': str(d.get('id', ''))[:128]}})
        elif typ in ('image', 'mface'):
            file_ref = str(d.get('file') or '')
            image_url = d.get('url') or (
                file_ref if file_ref.startswith(('https://', 'http://')) else '')
            out.append({'type': 'image', 'data': {
                'url': str(image_url)[:8192],
                'file': file_ref[:256],
                'summary': str(d.get('summary') or '')[:120],
            }})
        elif typ in ('file', 'onlinefile'):
            # The `file` field in OneBot file messages is commonly the NAME,
            # not a filesystem path. Never open it as a local path.
            name = safe_filename(str(d.get('file_name') or d.get('name') or d.get('file') or ''))
            try:
                size = int(d.get('file_size') or d.get('size') or 0)
            except (TypeError, ValueError):
                size = 0
            out.append({'type': 'file', 'data': {
                'name': name,
                'file_id': str(d.get('file_id') or d.get('id') or '')[:256],
                'file_size': min(max(0, size), 2**40),
                'url': str(d.get('url') or '')[:8192],
            }})
        else:
            out.append({'type': 'unsupported', 'data': {'label': str(typ)[:60]}})
    return out


def native_id(result):
    if not isinstance(result,Mapping):return None
    if result.get('status') not in (None,'ok') or result.get('retcode',0)!=0:return None
    data=result.get('data',result)
    mid=data.get('message_id') if isinstance(data,Mapping) else None
    if isinstance(mid,bool) or mid is None:return None
    mid=str(mid)
    return mid if mid.lstrip('-').isdigit() and len(mid)<=32 else None

async def to_onebot(item,fetch_media):
    result=[]
    quote=item.get('quote_message_id')
    if quote:
        if not str(quote).lstrip('-').isdigit():raise ValueError('Invalid native quote ID')
        result.append({'type':'reply','data':{'id':str(quote)}})
    for seg in item.get('segments') or [{'type':'text','text':item['text']}]:
        typ=seg.get('type')
        if typ=='text':result.append({'type':'text','data':{'text':seg['text']}})
        elif typ=='face':
            sid=str(seg['id'])
            if not sid.isdecimal() or len(sid)>5:raise ValueError('Invalid face ID')
            result.append({'type':'face','data':{'id':sid}})
        elif typ=='image':
            raw=await fetch_media(seg['media_id'])
            if len(raw)>MAX_BYTES:raise ValueError('Outbound image too large')
            result.append({'type':'image','data':{'file':'base64://'+base64.b64encode(raw).decode()}})
        else:raise ValueError('Unsupported outbound segment; no generic OneBot pass-through')
    if not result or len(result)>9:raise ValueError('Invalid outgoing message')
    return result
