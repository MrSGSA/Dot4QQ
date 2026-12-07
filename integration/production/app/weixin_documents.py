"""Render new family reply documents from the current turn's supplied text."""
from io import BytesIO
from pathlib import PurePosixPath


MAX_DOCUMENT_TEXT = 32_000
MAX_SLIDES = 16
MAX_SLIDE_TITLE = 160
MAX_SLIDE_TEXT = 1_200


def document_text(value, limit):
    if (not isinstance(value, str) or not value.strip() or len(value) > limit
            or any(ord(char) < 32 and char not in '\r\n\t' for char in value)):
        raise ValueError('invalid_weixin_document_text')
    return value


def render_document(filename, content):
    suffix = PurePosixPath(filename).suffix.lower()
    if suffix == '.pptx':
        slides = content.get('slides')
        if set(content) != {'slides'} or not isinstance(slides, list) or not 1 <= len(slides) <= MAX_SLIDES:
            raise ValueError('invalid_weixin_presentation')
        from pptx import Presentation
        from pptx.enum.text import MSO_AUTO_SIZE

        presentation = Presentation()
        for page in slides:
            if not isinstance(page, dict) or set(page) != {'title', 'text'}:
                raise ValueError('invalid_weixin_slide')
            title = document_text(page['title'], MAX_SLIDE_TITLE)
            body = document_text(page['text'], MAX_SLIDE_TEXT)
            slide = presentation.slides.add_slide(presentation.slide_layouts[1])
            slide.shapes.title.text = title
            frame = slide.placeholders[1].text_frame
            frame.text = body.replace('\r\n', '\n').replace('\r', '\n')
            frame.word_wrap = True
            frame.auto_size = MSO_AUTO_SIZE.TEXT_TO_FIT_SHAPE
        with BytesIO() as output:
            presentation.save(output)
            return output.getvalue()

    if suffix not in {'.txt', '.md', '.docx'} or set(content) != {'text'}:
        raise ValueError('invalid_weixin_document')
    body = document_text(content['text'], MAX_DOCUMENT_TEXT)
    if suffix != '.docx':
        return body.encode('utf-8')
    from docx import Document

    document = Document()
    for line in body.splitlines():
        if line.startswith('# '):
            document.add_heading(line[2:], level=1)
        elif line.startswith('## '):
            document.add_heading(line[3:], level=2)
        else:
            document.add_paragraph(line)
    with BytesIO() as output:
        document.save(output)
        return output.getvalue()
