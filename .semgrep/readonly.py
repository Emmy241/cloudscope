# Self-tests for readonly.yml: `semgrep --test .semgrep/`. Never imported or executed.
# ruleid: cloudscope-sdk-import-outside-aws-package
import boto3

# ruleid: cloudscope-sdk-import-outside-aws-package
from botocore.config import Config


def mutate(iam, s3, cloudtrail, lam, client, session):
    # ruleid: cloudscope-aws-write-call
    iam.delete_user(UserName="dev-alice")
    # ruleid: cloudscope-aws-write-call
    s3.put_bucket_policy(Bucket="b", Policy="{}")
    # ruleid: cloudscope-aws-write-call
    cloudtrail.stop_logging(Name="t")
    # ruleid: cloudscope-aws-write-call
    lam.invoke(FunctionName="f")
    # ruleid: cloudscope-aws-write-call
    tagger = s3.tag_resource
    # ruleid: cloudscope-aws-write-call-getattr
    getattr(client, "delete_bucket")(Bucket="b")
    # ruleid: cloudscope-no-endpoint-override
    session.client("s3", endpoint_url="http://169.254.169.254/")
    # ruleid: cloudscope-no-boto3-resource
    boto3.resource("s3")
    return tagger, Config


def read(iam, s3, paginator, app, parser):
    # ok: cloudscope-aws-write-call
    iam.get_account_authorization_details()
    # ok: cloudscope-aws-write-call
    s3.get_bucket_policy_status(Bucket="b")
    # ok: cloudscope-aws-write-call
    paginator.paginate(MaxItems=100)
    # ok: cloudscope-aws-write-call
    app.add_middleware(object)
    # ok: cloudscope-aws-write-call-getattr
    getattr(iam, "get_account_password_policy")()


def cookies(response):
    # ok: cloudscope-aws-write-call
    response.set_cookie("cloudscope_session", "v", httponly=True)
    # ok: cloudscope-aws-write-call
    response.delete_cookie("cloudscope_session")
    # Only the exact cookie names are excluded, not the prefix.
    # ruleid: cloudscope-aws-write-call
    return response.set_cookie_banner


def database():
    from sqlalchemy import create_engine

    # ok: cloudscope-aws-write-call
    engine = create_engine("postgresql+psycopg://")
    # ruleid: cloudscope-aws-write-call
    engine.sdk_client.delete_bucket(Bucket="b")
    return engine
