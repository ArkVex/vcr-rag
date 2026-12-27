"""Which library to use instead, when no safe release exists or the package is a fake.

The table lists only packages that are abandoned, renamed or superseded, with the usual
successor. It is maintained by hand: it is a starting point, not a drop-in guarantee.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher


@dataclass
class Replacement:
    name: str
    why: str


_HTTP = ("undici, or the built-in fetch", "request is no longer maintained")
_CRYPTO = ("node:crypto (built in)", "crypto-js is discontinued; Node and browsers include this")
_NPM = {
    "request": _HTTP,
    "request-promise": _HTTP,
    "request-promise-native": _HTTP,
    "crypto-js": _CRYPTO,
    "babel-traverse": ("@babel/traverse", "same project, current name"),
    "elliptic": ("@noble/curves", "maintained implementation of the same curves"),
    "ip": ("ipaddr.js", "maintained IP address parsing"),
    "hoek": ("@hapi/hoek", "same project, current name"),
    "boom": ("@hapi/boom", "same project, current name"),
    "joi": ("joi 17 or newer", "older releases are unmaintained"),
    "swig": ("nunjucks", "similar templates; swig is abandoned"),
    "swig-templates": ("nunjucks", "similar templates; swig is abandoned"),
    "node-uuid": ("uuid", "same project, current name"),
    "xmldom": ("@xmldom/xmldom", "same project, current name"),
    "vm2": ("isolated-vm", "vm2 is discontinued because its sandbox can be escaped"),
    "notevil": ("isolated-vm", "notevil is abandoned and can be escaped"),
    "node-sass": ("sass", "node-sass is discontinued"),
    "tslint": ("typescript-eslint", "tslint is discontinued"),
    "faker": ("@faker-js/faker", "community continuation after faker was sabotaged"),
    "colors": ("picocolors", "colors was sabotaged by its author in 2022"),
    "event-stream": ("node:stream (built in)", "event-stream once shipped malicious code"),
    "har-validator": ("ajv", "har-validator is discontinued"),
    "ejs-locals": ("ejs", "ejs-locals pins an old ejs"),
    "jade": ("pug", "same project, current name"),
    "coffee-script": ("coffeescript", "same project, current name"),
    "istanbul": ("nyc or c8", "istanbul 0.x is discontinued"),
    "phantomjs": ("puppeteer or playwright", "PhantomJS is discontinued"),
    "phantomjs-prebuilt": ("puppeteer or playwright", "PhantomJS is discontinued"),
    "html-pdf": ("puppeteer", "html-pdf depends on the discontinued PhantomJS"),
    "passport-saml": ("@node-saml/passport-saml", "same project, current name"),
    "npmconf": ("@npmcli/config", "same purpose, maintained by npm"),
    "fstream": ("tar", "current tar releases no longer need fstream"),
    "dicer": ("@fastify/busboy", "maintained multipart parser"),
    "growl": ("node-notifier", "growl is abandoned"),
    "lodash.set": ("lodash", "the separate package has no fixed release"),
    "lodash.template": ("lodash", "the separate package has no fixed release"),
    "xlsx": ("exceljs", "the copy on npm no longer receives fixes"),
}
_PYPI = {
    "pycrypto": ("pycryptodome", "maintained continuation; pycrypto is abandoned"),
    "python-jose": ("PyJWT", "maintained JWT library"),
    "ecdsa": ("cryptography", "the ecdsa authors do not fix timing attacks"),
    "rsa": ("cryptography", "rsa is archived"),
    "pypdf2": ("pypdf", "same project, current name"),
    "pypdf3": ("pypdf", "current project"),
    "pypdf4": ("pypdf", "current project"),
    "sklearn": ("scikit-learn", "the real name of the library"),
    "fitz": ("PyMuPDF", "the real name of the library"),
    "crypto": ("pycryptodome", "the library that provides the Crypto module"),
    "nose": ("pytest", "nose is abandoned"),
    "raven": ("sentry-sdk", "raven is discontinued"),
    "tensorflow-gpu": ("tensorflow", "the separate GPU package is discontinued"),
    "youtube-dl": ("yt-dlp", "maintained continuation"),
}
_TABLE = {"npm": _NPM, "PyPI": _PYPI}

# Names that fake packages commonly imitate.
_POPULAR = {
    "npm": """
        react react-dom react-router redux vue angular next nuxt svelte express koa fastify
        lodash underscore axios node-fetch undici chalk debug commander yargs inquirer ora
        cross-env dotenv rimraf mkdirp glob semver uuid moment dayjs date-fns typescript webpack
        vite rollup esbuild babel-cli eslint prettier jest mocha chai sinon puppeteer playwright
        mongoose mongodb mysql mysql2 sequelize sqlite3 redis ioredis socket.io ws cors
        body-parser cookie-parser jsonwebtoken bcrypt bcryptjs passport nodemailer nodemon pm2
        electron jquery bootstrap tailwindcss postcss autoprefixer sass ethers web3 discord.js
        openai langchain zod prisma graphql apollo-server nestjs handlebars ejs pug cheerio
        fs-extra async bluebird rxjs classnames styled-components node-sass gulp grunt""",
    "PyPI": """
        requests urllib3 numpy pandas scipy matplotlib scikit-learn tensorflow torch keras flask
        django fastapi starlette uvicorn sqlalchemy psycopg2 pymongo redis celery boto3 botocore
        beautifulsoup4 lxml selenium scrapy pillow opencv-python cryptography pycryptodome
        paramiko pyyaml python-dateutil pytz jinja2 markupsafe click colorama tqdm pytest
        setuptools pip wheel virtualenv openai langchain transformers discord.py aiohttp httpx
        pydantic python-dotenv web3 pyinstaller pygame""",
}


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def imitates(ecosystem: str, name: str) -> str | None:
    """The popular package a malicious name most likely imitates."""
    if name.startswith("@"):
        return None
    wanted, best, score = _plain(name), None, 0.0
    for popular in _POPULAR.get(ecosystem, "").split():
        if popular == name:
            return None
        plain = _plain(popular)
        ratio = 1.0 if plain == wanted else SequenceMatcher(None, plain, wanted).ratio()
        if ratio > score and (ratio == 1.0 or len(plain) >= 5):
            best, score = popular, ratio
    return best if score >= 0.85 else None


def replacement(ecosystem: str, name: str, *, malicious: bool) -> Replacement | None:
    known = _TABLE.get(ecosystem, {}).get(name.lower())
    if known:
        return Replacement(*known)
    if malicious and (real := imitates(ecosystem, name)):
        return Replacement(real, f"{name} looks like an imitation of this popular library")
    return None
