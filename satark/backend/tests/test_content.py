import io, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PIL import Image
from app.services.content import extract_document, validate_image

def png_bytes():
    output=io.BytesIO()
    Image.new('RGB',(40,30),'white').save(output,format='PNG')
    return output.getvalue()

class UploadValidationTests(unittest.TestCase):
    def test_valid_png_passes(self): validate_image(png_bytes(),'image/png')
    def test_mime_type_must_be_allowed(self):
        with self.assertRaisesRegex(ValueError,'PNG, JPG or WEBP'): validate_image(png_bytes(),'image/gif')
    def test_image_signature_must_match_mime(self):
        with self.assertRaisesRegex(ValueError,'does not match'): validate_image(png_bytes(),'image/jpeg')
    def test_image_bytes_are_validated(self):
        with self.assertRaisesRegex(ValueError,'couldn.t read'): validate_image(b'not an image','image/png')
    def test_empty_image_rejected(self):
        with self.assertRaisesRegex(ValueError,'empty'): validate_image(b'','image/png')
    def test_image_size_limit(self):
        with self.assertRaisesRegex(ValueError,'8 MB'): validate_image(b'x'*(8*1024*1024+1),'image/png')
    def test_text_document_extracts_utf8(self): self.assertEqual('Safety note',extract_document('note.txt','text/plain',b'Safety note'))
    def test_text_document_replaces_invalid_bytes(self): self.assertIn('replacement',extract_document('note.txt','text/plain',b'Bad \xff replacement'))
    def test_pdf_requires_pdf_signature(self):
        with self.assertRaisesRegex(ValueError,'valid PDF'): extract_document('note.pdf','application/pdf',b'plain text')
    def test_docx_is_rejected_clearly(self):
        with self.assertRaisesRegex(ValueError,r'text \(.txt\) and text-based PDF'): extract_document('note.docx','application/octet-stream',b'PK...')
    def test_document_size_limit(self):
        with self.assertRaisesRegex(ValueError,'8 MB'): extract_document('note.txt','text/plain',b'x'*(8*1024*1024+1))
    def test_empty_document_rejected(self):
        with self.assertRaisesRegex(ValueError,'empty'): extract_document('note.txt','text/plain',b'')

if __name__=='__main__': unittest.main()
