"""Bounded private media cache; never downloads arbitrary URLs or reads user paths."""
from __future__ import annotations
import base64, hashlib, io, json, os, secrets, threading, time, warnings
from pathlib import Path
from PIL import Image, ImageOps

MAX_UPLOAD = 10 * 1024 * 1024
FORMATS = {"PNG": "image/png", "JPEG": "image/jpeg", "GIF": "image/gif", "WEBP": "image/webp"}

class MediaStore:
    def __init__(self, db):
        self.db = db
        self.root = Path(os.getenv("DOT4QQ_MEDIA_DIR", str(Path(db.path).parent / "qq-media")))
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cap = max(16, min(4096, int(os.getenv("DOT4QQ_MEDIA_CACHE_MB", "512")))) * 1024**2
        self.ttl = max(1, min(90, int(os.getenv("DOT4QQ_MEDIA_TTL_DAYS", "7")))) * 86400
        self.lock = threading.RLock()
        with db.connect() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS q4_media (
                    id TEXT PRIMARY KEY, chat_id TEXT NOT NULL, sha TEXT NOT NULL,
                    mime TEXT NOT NULL, bytes INTEGER NOT NULL, preview_bytes INTEGER NOT NULL,
                    width INTEGER NOT NULL, height INTEGER NOT NULL, animated INTEGER NOT NULL,
                    created_at REAL NOT NULL, accessed_at REAL NOT NULL,
                    UNIQUE(chat_id,sha)
                );
                CREATE TABLE IF NOT EXISTS q4_stickers (
                    id TEXT PRIMARY KEY, media_id TEXT NOT NULL REFERENCES q4_media(id),
                    chat_id TEXT NOT NULL, label TEXT NOT NULL, tags TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS q4_media_refs (
                    media_id TEXT NOT NULL REFERENCES q4_media(id) ON DELETE CASCADE,
                    incoming_id TEXT NOT NULL REFERENCES incoming(id) ON DELETE CASCADE,
                    PRIMARY KEY(media_id,incoming_id)
                );
                CREATE TABLE IF NOT EXISTS q4_media_sends (
                    media_id TEXT NOT NULL REFERENCES q4_media(id) ON DELETE CASCADE,
                    reply_id TEXT NOT NULL REFERENCES outgoing(id) ON DELETE CASCADE,
                    PRIMARY KEY(media_id,reply_id)
                );
            """)

    def _path(self, media_id, preview=False):
        # Never interpolate caller-provided path components.
        if not media_id.startswith("media_") or len(media_id) != 38 or not all(
                x in "0123456789abcdef" for x in media_id[6:]):
            raise ValueError("Invalid managed media ID")
        p = self.root / (media_id + (".jpg" if preview else ".bin"))
        if p.is_symlink(): raise ValueError("Media symlink refused")
        return p

    def info(self, chat_id, media_id):
        self._path(media_id)
        with self.db.connect() as c:
            r = c.execute("SELECT * FROM q4_media WHERE id=? AND chat_id=?", (media_id,chat_id)).fetchone()
        if r is None: raise ValueError("Media unavailable/expired or not in this chat")
        return dict(r)

    @staticmethod
    def preview(raw):
        if not raw or len(raw) > MAX_UPLOAD: raise ValueError("Image must be <=10 MiB")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(io.BytesIO(raw)) as im:
                    fmt = im.format
                    if fmt not in FORMATS: raise ValueError("Only PNG/JPEG/GIF/WebP allowed")
                    w,h = im.size
                    if w*h > 25_000_000 or w < 1 or h < 1: raise ValueError("Image pixel limit exceeded")
                    animated = bool(getattr(im, "is_animated", False))
                    im.seek(0)
                    # Decode only first frame; do not process an unbounded animation.
                    pic = ImageOps.exif_transpose(im).convert("RGBA")
                    pic.thumbnail((1280,1280), Image.Resampling.LANCZOS)
                    out = Image.new("RGB", pic.size, "white")
                    out.paste(pic, mask=pic.getchannel("A"))
                    for quality in (82,65,45):
                        buf=io.BytesIO(); out.save(buf, format="JPEG",quality=quality,optimize=True)
                        if buf.tell() <= 220_000: break
                    while buf.tell() > 220_000:
                        out.thumbnail((max(1,out.width//2),max(1,out.height//2)))
                        buf=io.BytesIO();out.save(buf,format="JPEG",quality=65)
                    return FORMATS[fmt],w,h,animated,buf.getvalue()
        except (OSError, SyntaxError, Image.DecompressionBombWarning, Image.DecompressionBombError) as exc:
            raise ValueError("Invalid or unsafe image") from exc

    def _protected(self, c, mid):
        if c.execute("SELECT 1 FROM q4_stickers WHERE media_id=?",(mid,)).fetchone(): return True
        if c.execute("""SELECT 1 FROM q4_media_sends s JOIN outgoing o ON o.id=s.reply_id
            WHERE s.media_id=? AND o.state IN ('simulated','sending','needs_review')""",(mid,)).fetchone(): return True
        # Pending inputs / open leases must not lose their media.
        return bool(c.execute("""SELECT 1 FROM q4_media_refs r JOIN incoming i ON i.id=r.incoming_id
            LEFT JOIN outgoing o ON o.reply_to=i.id LEFT JOIN q4_handled h ON h.incoming_id=i.id
            WHERE r.media_id=? AND o.id IS NULL AND h.incoming_id IS NULL""",(mid,)).fetchone())

    def gc(self, needed=0):
        with self.lock, self.db.connect() as c:
            rows=c.execute("SELECT * FROM q4_media ORDER BY accessed_at,id").fetchall()
            known={r['id'] for r in rows}
            for orphan in self.root.glob('media_*.*'):
                if orphan.suffix in ('.bin','.jpg') and orphan.stem not in known:
                    try: self._path(orphan.stem)
                    except ValueError: continue
                    orphan.unlink(missing_ok=True)
            total=sum(r['bytes']+r['preview_bytes'] for r in rows)
            deleted=0
            for r in rows:
                if total+needed <= self.cap and r['accessed_at'] >= time.time()-self.ttl: continue
                if self._protected(c,r['id']): continue
                self._path(r['id']).unlink(missing_ok=True)
                self._path(r['id'],True).unlink(missing_ok=True)
                c.execute("DELETE FROM q4_media WHERE id=?",(r['id'],))
                total -= r['bytes']+r['preview_bytes']; deleted+=1
            if total+needed > self.cap: raise ValueError("Media quota full; protected media is not evicted")
            return {"bytes":total,"limit_bytes":self.cap,"removed":deleted}

    def put(self, chat_id, raw):
        sha=hashlib.sha256(raw).hexdigest()
        with self.lock:
            with self.db.connect() as c:
                old=c.execute("SELECT * FROM q4_media WHERE chat_id=? AND sha=?",(chat_id,sha)).fetchone()
                if old and self._path(old['id']).exists():
                    c.execute("UPDATE q4_media SET accessed_at=? WHERE id=?",(time.time(),old['id']))
                    return dict(old)
            mime,w,h,animated,preview=self.preview(raw)
            self.gc(len(raw)+len(preview))
            mid="media_"+secrets.token_hex(16)
            files=[]
            try:
                for content,p in [(raw,self._path(mid)),(preview,self._path(mid,True))]:
                    with p.open("xb") as f: f.write(content)
                    p.chmod(0o600);files.append(p)
                with self.db.connect() as c:
                    c.execute("INSERT INTO q4_media VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (mid,chat_id,sha,mime,len(raw),len(preview),w,h,int(animated),time.time(),time.time()))
            except Exception:
                for p in files:p.unlink(missing_ok=True)
                raise
            return self.info(chat_id,mid)

    def read(self, chat_id, mid, preview=False):
        with self.lock:
            info=self.info(chat_id,mid)
            try: raw=self._path(mid,preview).read_bytes()
            except FileNotFoundError: raise ValueError("Media file expired or missing") from None
            with self.db.connect() as c: c.execute("UPDATE q4_media SET accessed_at=? WHERE id=?",(time.time(),mid))
            return raw,("image/jpeg" if preview else info['mime']),info

    def blocks(self, chat_id, mid):
        raw,mime,info=self.read(chat_id,mid,True)
        note={"media_id":mid,"preview":"first frame" if info['animated'] else "resized preview",
              "original_width":info['width'],"original_height":info['height'],"animated":bool(info['animated'])}
        return [{"type":"text","text":json.dumps(note,ensure_ascii=False)},
                {"type":"image","mimeType":mime,"data":base64.b64encode(raw).decode()}]

    def stickers(self, chat_id):
        with self.db.connect() as c:
            return [dict(id=r['id'],media_id=r['media_id'],label=r['label'],tags=json.loads(r['tags']))
                for r in c.execute("SELECT * FROM q4_stickers WHERE chat_id=? ORDER BY label,id LIMIT 60",(chat_id,))]

    def add_sticker(self, chat_id, msg):
        self.info(chat_id,msg.media_id)
        with self.lock,self.db.connect() as c:
            if c.execute("SELECT COUNT(*) FROM q4_stickers WHERE chat_id=?",(chat_id,)).fetchone()[0]>=60:
                raise ValueError("At most 60 curated stickers")
            sid='sticker_'+secrets.token_hex(12)
            c.execute("INSERT INTO q4_stickers VALUES(?,?,?,?,?)",
                (sid,msg.media_id,chat_id,msg.label,json.dumps(msg.tags,ensure_ascii=False)))
        return {"sticker_id":sid,"media_id":msg.media_id,"label":msg.label}
