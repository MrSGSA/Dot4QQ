"""Small synthetic OPC documents and a real PNG; no user files or network."""
import io
import zipfile
from PIL import Image


def png():
    output=io.BytesIO();Image.new('RGB',(80,30),'white').save(output,format='PNG');return output.getvalue()


def office(extension,*,extras=None):
    word=extension=='.docx'
    main='word/document.xml' if word else 'ppt/presentation.xml'
    content_type=('application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'
        if word else 'application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml')
    types=('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/{main}" ContentType="{content_type}"/>'
        +('' if word else '<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>')+'</Types>')
    relationships=('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{main}"/></Relationships>')
    document=('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:body><w:p><w:r><w:t>Dot4QQ synthetic result</w:t></w:r></w:p><w:sectPr/></w:body></w:document>')
    presentation=('<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>'
        '<p:sldSz cx="9144000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>')
    entries={'[Content_Types].xml':types,'_rels/.rels':relationships,main:document if word else presentation}
    if not word:
        entries['ppt/_rels/presentation.xml.rels']=('<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>')
        entries['ppt/slides/slide1.xml']=('<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld></p:sld>')
    entries.update(extras or {})
    output=io.BytesIO()
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for name,value in entries.items():archive.writestr(name,value)
    return output.getvalue()
