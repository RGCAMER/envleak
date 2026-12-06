import os

DEBUG = os.environ.get("DEBUG") == "1"
GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]
DATABASE_URL = os.environ["DATABASE_URL"]
