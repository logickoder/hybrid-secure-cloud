import pytest

from vault.models import StoredFile


@pytest.mark.parametrize(
    ('name', 'kind'),
    [
        ('report.PDF', 'pdf'),
        ('notes.docx', 'doc'),
        ('data.csv', 'sheet'),
        ('deck.pptx', 'slides'),
        ('photo.jpeg', 'image'),
        ('backup.tar.gz', 'archive'),
        ('README', 'other'),
        ('setup.bin', 'other'),
        ('file.', 'other'),
        ('.env', 'other'),
        ('logo.svg', 'image'),
    ],
)
def test_kind_from_extension(name: str, kind: str) -> None:
    assert StoredFile(name=name).kind == kind


@pytest.mark.parametrize(('name', 'icon'), [('photo.png', 'i-image'), ('report.pdf', 'i-file'), ('README', 'i-file')])
def test_icon_from_kind(name: str, icon: str) -> None:
    assert StoredFile(name=name).icon == icon
