"""The S3 backend, against botocore's Stubber (no network): what it sends, and how it maps S3's errors."""

from __future__ import annotations

import asyncio
import io

import boto3
import pytest
from botocore.stub import Stubber
from fastapi import HTTPException

from pufferblow.api.storage.s3_storage import S3StorageBackend

BUCKET = "pb-test"
_real_client = boto3.client


def _make(
    monkeypatch,
    *,
    endpoint_url: str | None = None,
    head_error: str | None = None,
    region: str = "eu-west-1",
):
    client = _real_client(
        "s3",
        aws_access_key_id="k",
        aws_secret_access_key="s",
        region_name=region,
        endpoint_url=endpoint_url,
    )
    stub = Stubber(client)
    if head_error:
        stub.add_client_error(
            "head_bucket",
            service_error_code=head_error,
            http_status_code=int(head_error),
        )
    else:
        stub.add_response("head_bucket", {}, {"Bucket": BUCKET})
    stub.activate()
    monkeypatch.setattr(boto3, "client", lambda *a, **k: client)
    config = {
        "bucket_name": BUCKET,
        "region": region,
        "access_key": "k",
        "secret_key": "s",
        "endpoint_url": endpoint_url,
    }
    if head_error:
        return config, stub, None
    return config, stub, S3StorageBackend(config)


def run(coro):
    return asyncio.run(coro)


def test_a_bucket_name_is_required():
    with pytest.raises(ValueError, match="bucket_name"):
        S3StorageBackend({})


@pytest.mark.parametrize(
    "code,message",
    [("403", "No access"), ("404", "does not exist"), ("500", "S3 connection failed")],
)
def test_connection_problems_are_reported_in_plain_words(monkeypatch, code, message):
    config, _, _ = _make(monkeypatch, head_error=code)

    with pytest.raises(ValueError, match=message):
        S3StorageBackend(config)


def test_upload_sends_the_normalised_key_and_stringified_metadata(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_response(
        "put_object",
        {},
        {"Bucket": BUCKET, "Key": "a/b.txt", "Body": b"hi", "Metadata": {"n": "3"}},
    )

    url = run(backend.upload_file(b"hi", "a/b.txt", {"n": 3}))

    assert url == f"https://{BUCKET}.s3.eu-west-1.amazonaws.com/a/b.txt"
    stub.assert_no_pending_responses()


def test_a_failed_upload_is_a_500_with_the_s3_message(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_client_error(
        "put_object",
        service_error_code="InternalError",
        service_message="boom",
        http_status_code=500,
    )

    with pytest.raises(HTTPException) as err:
        run(backend.upload_file(b"x", "a.txt"))

    assert err.value.status_code == 500 and "boom" in err.value.detail


def test_download_returns_the_bytes(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_response(
        "get_object", {"Body": _body(b"payload")}, {"Bucket": BUCKET, "Key": "a.txt"}
    )

    assert run(backend.download_file("a.txt")) == b"payload"


def _body(data: bytes):
    from botocore.response import StreamingBody

    return StreamingBody(io.BytesIO(data), len(data))


def test_downloading_a_missing_file_is_a_404(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_client_error(
        "get_object", service_error_code="NoSuchKey", http_status_code=404
    )

    with pytest.raises(HTTPException) as err:
        run(backend.download_file("gone.txt"))

    assert err.value.status_code == 404


def test_other_download_failures_are_a_500(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_client_error(
        "get_object",
        service_error_code="InternalError",
        service_message="down",
        http_status_code=500,
    )

    with pytest.raises(HTTPException) as err:
        run(backend.download_file("a.txt"))

    assert err.value.status_code == 500


def test_delete_reports_success_and_failure_as_a_bool(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_response("delete_object", {}, {"Bucket": BUCKET, "Key": "a.txt"})
    stub.add_client_error(
        "delete_object", service_error_code="AccessDenied", http_status_code=403
    )

    assert run(backend.delete_file("a.txt")) is True
    assert run(backend.delete_file("a.txt")) is False


def test_file_exists_is_false_for_any_error(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_response("head_object", {}, {"Bucket": BUCKET, "Key": "a.txt"})
    stub.add_client_error("head_object", service_error_code="404", http_status_code=404)
    stub.add_client_error("head_object", service_error_code="403", http_status_code=403)

    assert run(backend.file_exists("a.txt")) is True
    assert run(backend.file_exists("a.txt")) is False
    assert run(backend.file_exists("a.txt")) is False


def test_public_urls_use_the_bucket_host_or_the_custom_endpoint(monkeypatch):
    _, _, aws = _make(monkeypatch)
    _, _, minio = _make(monkeypatch, endpoint_url="https://minio.example.org")

    assert (
        run(aws.get_file_url("x/y.png"))
        == f"https://{BUCKET}.s3.eu-west-1.amazonaws.com/x/y.png"
    )
    assert (
        run(minio.get_file_url("x/y.png"))
        == f"https://minio.example.org/{BUCKET}/x/y.png"
    )


def test_a_signed_url_carries_an_expiry(monkeypatch):
    _, _, backend = _make(monkeypatch)

    url = run(backend.get_file_url("x/y.png", expires_in=60))

    assert "Signature=" in url and "Expires=" in url


def test_listing_walks_every_page(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_response(
        "list_objects_v2",
        {
            "Contents": [{"Key": "a/1"}],
            "IsTruncated": True,
            "NextContinuationToken": "t",
        },
        {"Bucket": BUCKET, "Prefix": "a/"},
    )
    stub.add_response(
        "list_objects_v2",
        {"Contents": [{"Key": "a/2"}]},
        {"Bucket": BUCKET, "Prefix": "a/", "ContinuationToken": "t"},
    )

    assert run(backend.list_files("a/")) == ["a/1", "a/2"]


def test_storage_info_adds_up_objects_and_sizes(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_response(
        "get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": BUCKET}
    )
    stub.add_response(
        "list_objects_v2",
        {"Contents": [{"Key": "a", "Size": 10}, {"Key": "b", "Size": 30}]},
        {"Bucket": BUCKET},
    )

    info = run(backend.get_storage_info())

    assert (info["total_objects"], info["total_size_bytes"], info["region"]) == (
        2,
        40,
        "eu-west-1",
    )


def test_storage_info_names_us_east_1_when_s3_reports_no_constraint(monkeypatch):
    """S3 answers a null LocationConstraint for us-east-1; that must not surface as region None."""
    _, stub, backend = _make(monkeypatch, region="us-east-1")
    stub.add_response("get_bucket_location", {}, {"Bucket": BUCKET})
    stub.add_response("list_objects_v2", {}, {"Bucket": BUCKET})

    assert run(backend.get_storage_info())["region"] == "us-east-1"


def test_storage_info_returns_the_error_instead_of_raising(monkeypatch):
    _, stub, backend = _make(monkeypatch)
    stub.add_client_error(
        "get_bucket_location",
        service_error_code="AccessDenied",
        service_message="nope",
        http_status_code=403,
    )

    info = run(backend.get_storage_info())

    assert "nope" in info["error"] and "total_objects" not in info


def test_s3_never_runs_out_of_space(monkeypatch):
    _, _, backend = _make(monkeypatch)

    assert run(backend.check_space_available(10**15)) is True


@pytest.mark.parametrize(
    "constraint,expected",
    [
        (None, "us-east-1"),
        ("", "us-east-1"),
        ("EU", "eu-west-1"),
        ("ap-south-1", "ap-south-1"),
    ],
)
def test_the_bucket_region_is_normalised(monkeypatch, constraint, expected):
    _, _, backend = _make(monkeypatch)

    class Paginator:
        def paginate(self, **_):
            return [{}]

    backend.s3_client = type(
        "C",
        (),
        {
            "get_bucket_location": lambda self, **_: {"LocationConstraint": constraint},
            "get_paginator": lambda self, _: Paginator(),
        },
    )()

    assert run(backend.get_storage_info())["region"] == expected
