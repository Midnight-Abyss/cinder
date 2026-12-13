import hashlib
from io import BytesIO

import pytest

from isolation.s3_ciphertext_archive import S3ArchiveIntegrityError, S3CiphertextArchive


class FakeS3:
    def __init__(self):
        self.objects = {}
        self.put_params = None

    def put_object(self, **kwargs):
        self.put_params = kwargs
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = {
            "Body": kwargs["Body"],
            "Metadata": kwargs["Metadata"],
        }
        return {"VersionId": "version-1"}

    def get_object(self, Bucket, Key):
        item = self.objects[(Bucket, Key)]
        return {"Body": BytesIO(item["Body"]), "Metadata": item["Metadata"]}


def test_archive_stores_ciphertext_with_digest_and_server_side_encryption():
    client = FakeS3()
    archive = S3CiphertextArchive(client, "private-bucket", kms_key_id="alias/cinder")
    ciphertext = b"\x00encrypted-payload"
    result = archive.put_ciphertext("sample/entry.bin", ciphertext)

    assert result["sha256"] == hashlib.sha256(ciphertext).hexdigest()
    assert result["version_id"] == "version-1"
    assert client.put_params["Body"] == ciphertext
    assert client.put_params["ServerSideEncryption"] == "aws:kms"
    assert client.put_params["SSEKMSKeyId"] == "alias/cinder"
    assert archive.get_ciphertext("sample/entry.bin") == ciphertext


def test_archive_rejects_plain_invalid_payload_and_unsafe_keys():
    archive = S3CiphertextArchive(FakeS3(), "private-bucket")
    with pytest.raises(ValueError):
        archive.put_ciphertext("../escape", b"ciphertext")
    with pytest.raises(ValueError):
        archive.put_ciphertext("sample", b"")
    with pytest.raises(ValueError):
        archive.put_ciphertext("sample", "not-bytes")


def test_archive_rejects_corrupted_object():
    client = FakeS3()
    archive = S3CiphertextArchive(client, "private-bucket")
    archive.put_ciphertext("sample.bin", b"ciphertext")
    client.objects[("private-bucket", "cinder/quarantine/sample.bin")]["Body"] = b"tampered"
    with pytest.raises(S3ArchiveIntegrityError):
        archive.get_ciphertext("sample.bin")
