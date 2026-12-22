"""Reference lists used by checker.py. Plain data, no logic."""

# Python's built-in modules, from sys.stdlib_module_names, plus a few added or removed in other versions.
PY_STDLIB = set("""
    __future__ abc aifc annotationlib antigravity argparse array ast asynchat asyncio asyncore atexit
    audioop base64 bdb binascii binhex bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd
    code codecs codeop collections colorsys compileall compression concurrent configparser contextlib
    contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis
    distutils doctest email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch
    fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib
    heapq hmac html http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools json
    keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap
    modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode
    operator optparse os ossaudiodev pathlib pdb pickle pickletools pipes pkgutil platform plistlib
    poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat
    queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors
    shelve shlex shutil signal site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile
    sre_constants sre_parse ssl stat statistics string stringprep struct subprocess sunau symtable sys
    sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time timeit
    tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing
    unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref
    xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo
""".split())

# Node.js built-in modules.
NODE_BUILTINS = set("""
    assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel
    dns domain events fs http http2 https inspector module net os path perf_hooks process punycode
    querystring readline repl sea sqlite stream string_decoder sys test timers tls trace_events tty url
    util v8 vm wasi worker_threads zlib
""".split())

# Python import names that differ from the package you install (import=package).
IMPORT_TO_PACKAGE = dict(pair.split('=') for pair in """
    Bio=biopython Crypto=pycryptodome Cryptodome=pycryptodomex MySQLdb=mysqlclient OpenSSL=pyOpenSSL
    PIL=Pillow Xlib=python-xlib attr=attrs bs4=beautifulsoup4 cairo=pycairo consul=python-consul
    corsheaders=django-cors-headers cv2=opencv-python dateutil=python-dateutil discord=discord.py
    dns=dnspython docx=python-docx dotenv=python-dotenv elftools=pyelftools engineio=python-engineio
    environ=django-environ faiss=faiss-cpu fitz=PyMuPDF flask_cors=flask-cors flask_login=Flask-Login
    flask_sqlalchemy=Flask-SQLAlchemy flask_wtf=Flask-WTF gi=PyGObject git=GitPython github=PyGithub
    gitlab=python-gitlab jose=python-jose jwt=PyJWT kafka=kafka-python ldap=python-ldap
    magic=python-magic memcache=python-memcached mpl_toolkits=matplotlib multipart=python-multipart
    nacl=PyNaCl nmap=python-nmap pkg_resources=setuptools pptx=python-pptx pwn=pwntools pylab=matplotlib
    pythoncom=pywin32 rest_framework=djangorestframework ruamel=ruamel.yaml
    sentence_transformers=sentence-transformers serial=pyserial skimage=scikit-image
    sklearn=scikit-learn slugify=python-slugify socketio=python-socketio
    speech_recognition=SpeechRecognition telegram=python-telegram-bot tlsh=py-tlsh umap=umap-learn
    usb=pyusb vt=vt-py websocket=websocket-client whois=python-whois win32api=pywin32 win32con=pywin32
    wx=wxPython yaml=PyYAML yara=yara-python zmq=pyzmq
""".split())
