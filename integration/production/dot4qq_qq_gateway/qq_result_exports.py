"""Original Dot result files use the existing send/ACK protocol, not a model."""
import base64
import binascii
import hashlib

from .qq_text_exports import TextOutputWorker
from .qq_result_formats import MAX_RESULT_BYTES,validate_result


class ResultOutputWorker(TextOutputWorker):
    route = '/bridge/results/exports'
    journal_table = 'q4_result_send_journal'

    def validate(self,item,payload):
        self.validate_binding(item,payload)
        encoded=payload.get('content_base64')
        if not isinstance(encoded,str) or len(encoded)>((MAX_RESULT_BYTES+2)//3)*4:
            raise ValueError('invalid_result_payload')
        try:raw=base64.b64decode(encoded,validate=True)
        except (ValueError,binascii.Error):raise ValueError('invalid_result_payload') from None
        if (type(payload.get('bytes')) is not int or len(raw)!=payload['bytes']
                or hashlib.sha256(raw).hexdigest()!=payload.get('sha256') or payload.get('result_file') is not True):
            raise ValueError('result_integrity_failed')
        filename=payload.get('filename')
        validate_result(filename,raw,payload.get('mime_type'))
        return filename,base64.b64encode(raw).decode('ascii')

    def segments(self,filename,encoded):
        if filename.lower().endswith('.png'):
            return [{'type':'image','data':{'file':'base64://'+encoded}}]
        return super().segments(filename,encoded)
