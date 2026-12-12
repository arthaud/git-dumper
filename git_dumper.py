#!/usr/bin/env python3
from __future__ import annotations

import argparse
import multiprocessing
import ntpath
import os
import os.path
import re
import socket
import subprocess
import sys
import traceback
import urllib.parse
from collections.abc import Iterable
from contextlib import closing
from typing import Any, TextIO

import bs4
import dulwich.index
import dulwich.object_format
import dulwich.objects
import dulwich.pack
import requests
import requests.adapters
import socks
import urllib3
from requests.structures import CaseInsensitiveDict
from requests_pkcs12 import Pkcs12Adapter


def printf(fmt: str, *args: object, file: TextIO = sys.stdout) -> None:
    if args:
        fmt = fmt % args

    file.write(fmt)
    file.flush()


def is_html(response: requests.Response) -> bool:
    """Return True if the response is a HTML webpage"""
    return (
        "Content-Type" in response.headers
        and "text/html" in response.headers["Content-Type"]
    )


def is_safe_path(path: str, directory: str) -> bool:
    """Return True if writing attacker-controlled `path` stays in `directory`.

    Reject absolute paths and any `..` component. Backslashes are normalized to
    `/` first: on POSIX `..\\..\\x` is one filename, but it escapes on Windows.
    """
    normalized = path.replace("\\", "/")

    if ntpath.isabs(path) or normalized.startswith("/"):
        return False

    if ".." in normalized.split("/"):
        return False

    root = os.path.realpath(directory)
    target = os.path.realpath(os.path.join(root, *normalized.split("/")))
    try:
        return os.path.commonpath((target, root)) == root
    except ValueError:
        # Mixed path kinds (e.g. different drives on Windows): not under root.
        return False


def get_indexed_files(
    response: requests.Response, directory: str
) -> list[str]:
    """Return all the files in the directory index webpage"""
    html = bs4.BeautifulSoup(response.text, "html.parser")
    files = []

    for link in html.find_all("a"):
        href = link.get("href")
        if not isinstance(href, str):
            continue

        url = urllib.parse.urlparse(href)
        if (
            url.path
            and is_safe_path(url.path, directory)
            and not url.scheme
            and not url.netloc
        ):
            files.append(url.path)

    return files


def verify_response(
    response: requests.Response, any_status: bool = False
) -> tuple[bool, str]:
    if not any_status and response.status_code != 200:
        return (
            False,
            f"[-] %s/%s responded with status code {response.status_code}\n",
        )
    elif (
        "Content-Length" in response.headers
        and response.headers["Content-Length"] == 0
    ):
        return False, "[-] %s/%s responded with a zero-length body\n"
    elif (
        "Content-Type" in response.headers
        and "text/html" in response.headers["Content-Type"]
    ):
        return False, "[-] %s/%s responded with HTML\n"
    else:
        return True, ""


def create_intermediate_dirs(path: str) -> None:
    """Create intermediate directories, if necessary"""

    dirname, basename = os.path.split(path)

    if dirname and not os.path.exists(dirname):
        try:
            os.makedirs(dirname)
        except FileExistsError:
            pass  # race condition


def get_referenced_sha1(obj_file: dulwich.objects.ShaFile) -> list[str]:
    """Return all the referenced SHA1 in the given object file"""
    objs = []

    if isinstance(obj_file, dulwich.objects.Commit):
        objs.append(obj_file.tree.decode())

        for parent in obj_file.parents:
            objs.append(parent.decode())
    elif isinstance(obj_file, dulwich.objects.Tree):
        for item in obj_file.iteritems():
            objs.append(item.sha.decode())
    elif isinstance(obj_file, dulwich.objects.Blob):
        pass
    elif isinstance(obj_file, dulwich.objects.Tag):
        pass
    else:
        printf(
            "error: unexpected object type: %r\n" % obj_file, file=sys.stderr
        )
        sys.exit(1)

    return objs


class Worker(multiprocessing.Process):
    """Worker for process_tasks"""

    def __init__(
        self,
        pending_tasks: multiprocessing.Queue[Any],
        tasks_done: multiprocessing.Queue[Any],
        args: tuple[Any, ...],
    ) -> None:
        super().__init__()
        self.daemon = True
        self.pending_tasks = pending_tasks
        self.tasks_done = tasks_done
        self.args = args

    def run(self) -> None:
        # initialize process
        self.init(*self.args)

        # fetch and do tasks
        while True:
            task = self.pending_tasks.get(block=True)

            if task is None:  # end signal
                return

            try:
                result = self.do_task(task, *self.args)
            except Exception:
                printf("Task %s raised exception:\n", task, file=sys.stderr)
                traceback.print_exc()
                result = []

            assert isinstance(result, list), (
                "do_task() should return a list of tasks"
            )

            self.tasks_done.put(result)

    def init(
        self,
        url: str,
        directory: str,
        retry: int,
        timeout: int,
        http_headers: dict[str, str],
        client_cert_p12: str | None = None,
        client_cert_p12_password: str | None = None,
        method: str = "GET",
        any_status: bool = False,
    ) -> None:
        raise NotImplementedError

    def do_task(
        self,
        task: str,
        /,
        url: str,
        directory: str,
        retry: int,
        timeout: int,
        http_headers: dict[str, str],
        client_cert_p12: str | None = None,
        client_cert_p12_password: str | None = None,
        method: str = "GET",
        any_status: bool = False,
    ) -> list[str]:
        raise NotImplementedError


def process_tasks(
    initial_tasks: Iterable[str],
    worker: type[Worker],
    jobs: int,
    args: tuple[Any, ...] = (),
    tasks_done: set[str] | None = None,
) -> None:
    """Process tasks in parallel"""

    if not initial_tasks:
        return

    tasks_seen = set(tasks_done) if tasks_done else set()
    pending_tasks: multiprocessing.Queue[Any] = multiprocessing.Queue()
    done_queue: multiprocessing.Queue[Any] = multiprocessing.Queue()
    num_pending_tasks = 0

    # add all initial tasks in the queue
    for task in initial_tasks:
        assert task is not None

        if task not in tasks_seen:
            pending_tasks.put(task)
            num_pending_tasks += 1
            tasks_seen.add(task)

    # initialize processes
    processes = [worker(pending_tasks, done_queue, args) for _ in range(jobs)]

    # launch them all
    for p in processes:
        p.start()

    # collect task results
    while num_pending_tasks > 0:
        task_result = done_queue.get(block=True)
        num_pending_tasks -= 1

        for task in task_result:
            assert task is not None

            if task not in tasks_seen:
                pending_tasks.put(task)
                num_pending_tasks += 1
                tasks_seen.add(task)

    # send termination signal (task=None)
    for _ in range(jobs):
        pending_tasks.put(None)

    # join all
    for p in processes:
        p.join()


class DownloadWorker(Worker):
    """Download a list of files"""

    def init(
        self,
        url: str,
        directory: str,
        retry: int,
        timeout: int,
        http_headers: dict[str, str],
        client_cert_p12: str | None = None,
        client_cert_p12_password: str | None = None,
        method: str = "GET",
        any_status: bool = False,
    ) -> None:
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers = CaseInsensitiveDict(http_headers)
        if client_cert_p12:
            self.session.mount(
                url,
                Pkcs12Adapter(
                    pkcs12_filename=client_cert_p12,
                    pkcs12_password=client_cert_p12_password,
                ),
            )
        else:
            self.session.mount(
                url, requests.adapters.HTTPAdapter(max_retries=retry)
            )

    def do_task(
        self,
        filepath: str,
        /,
        url: str,
        directory: str,
        retry: int,
        timeout: int,
        http_headers: dict[str, str],
        client_cert_p12: str | None = None,
        client_cert_p12_password: str | None = None,
        method: str = "GET",
        any_status: bool = False,
    ) -> list[str]:
        if os.path.isfile(os.path.join(directory, filepath)):
            printf("[-] Already downloaded %s/%s\n", url, filepath)
            return []

        with closing(
            self.session.request(
                method,
                "%s/%s" % (url, filepath),
                allow_redirects=False,
                stream=True,
                timeout=timeout,
            )
        ) as response:
            printf(
                "[-] Fetching %s/%s [%d]\n",
                url,
                filepath,
                response.status_code,
            )

            valid, error_message = verify_response(response, any_status)
            if not valid:
                printf(error_message, url, filepath, file=sys.stderr)
                return []

            abspath = os.path.abspath(os.path.join(directory, filepath))
            create_intermediate_dirs(abspath)

            # write file
            with open(abspath, "wb") as f:
                for chunk in response.iter_content(4096):
                    f.write(chunk)

            return []


class RecursiveDownloadWorker(DownloadWorker):
    """Download a directory recursively"""

    def do_task(
        self,
        filepath: str,
        /,
        url: str,
        directory: str,
        retry: int,
        timeout: int,
        http_headers: dict[str, str],
        client_cert_p12: str | None = None,
        client_cert_p12_password: str | None = None,
        method: str = "GET",
        any_status: bool = False,
    ) -> list[str]:
        if os.path.isfile(os.path.join(directory, filepath)):
            printf("[-] Already downloaded %s/%s\n", url, filepath)
            return []

        with closing(
            self.session.request(
                method,
                "%s/%s" % (url, filepath),
                allow_redirects=False,
                stream=True,
                timeout=timeout,
            )
        ) as response:
            printf(
                "[-] Fetching %s/%s [%d]\n",
                url,
                filepath,
                response.status_code,
            )

            if (
                response.status_code in (301, 302)
                and "Location" in response.headers
                and response.headers["Location"].endswith(filepath + "/")
            ):
                return [filepath + "/"]

            if filepath.endswith("/"):  # directory index
                assert is_html(response)

                return [
                    filepath + filename
                    for filename in get_indexed_files(response, directory)
                ]
            else:  # file
                valid, error_message = verify_response(response, any_status)
                if not valid:
                    printf(error_message, url, filepath, file=sys.stderr)
                    return []

                abspath = os.path.abspath(os.path.join(directory, filepath))
                create_intermediate_dirs(abspath)

                # write file
                with open(abspath, "wb") as f:
                    for chunk in response.iter_content(4096):
                        f.write(chunk)

                return []


class FindRefsWorker(DownloadWorker):
    """Find refs/"""

    def do_task(
        self,
        filepath: str,
        /,
        url: str,
        directory: str,
        retry: int,
        timeout: int,
        http_headers: dict[str, str],
        client_cert_p12: str | None = None,
        client_cert_p12_password: str | None = None,
        method: str = "GET",
        any_status: bool = False,
    ) -> list[str]:
        response = self.session.request(
            method,
            "%s/%s" % (url, filepath),
            allow_redirects=False,
            timeout=timeout,
        )
        printf(
            "[-] Fetching %s/%s [%d]\n", url, filepath, response.status_code
        )

        valid, error_message = verify_response(response, any_status)
        if not valid:
            printf(error_message, url, filepath, file=sys.stderr)
            return []

        abspath = os.path.abspath(os.path.join(directory, filepath))
        create_intermediate_dirs(abspath)

        # write file
        with open(abspath, "w") as f:
            f.write(response.text)

        # find refs
        tasks = []

        for ref_match in re.findall(
            r"(refs(/[a-zA-Z0-9\-\.\_\*]+)+)", response.text
        ):
            ref = ref_match[0]
            if not ref.endswith("*") and is_safe_path(ref, directory):
                tasks.append(".git/%s" % ref)
                tasks.append(".git/logs/%s" % ref)

        return tasks


class FindObjectsWorker(DownloadWorker):
    """Find objects"""

    def do_task(
        self,
        obj: str,
        /,
        url: str,
        directory: str,
        retry: int,
        timeout: int,
        http_headers: dict[str, str],
        client_cert_p12: str | None = None,
        client_cert_p12_password: str | None = None,
        method: str = "GET",
        any_status: bool = False,
    ) -> list[str]:
        filepath = ".git/objects/%s/%s" % (obj[:2], obj[2:])

        if os.path.isfile(os.path.join(directory, filepath)):
            printf("[-] Already downloaded %s/%s\n", url, filepath)
        else:
            response = self.session.request(
                method,
                "%s/%s" % (url, filepath),
                allow_redirects=False,
                timeout=timeout,
            )
            printf(
                "[-] Fetching %s/%s [%d]\n",
                url,
                filepath,
                response.status_code,
            )

            valid, error_message = verify_response(response, any_status)
            if not valid:
                printf(error_message, url, filepath, file=sys.stderr)
                return []

            abspath = os.path.abspath(os.path.join(directory, filepath))
            create_intermediate_dirs(abspath)

            # write file
            with open(abspath, "wb") as f:
                f.write(response.content)

        abspath = os.path.abspath(os.path.join(directory, filepath))
        # parse object file to find other objects
        obj_file = dulwich.objects.ShaFile.from_path(abspath)
        return get_referenced_sha1(obj_file)


def disable_unsafe_git_files(git_dir: str = ".git") -> None:
    """Neutralize attacker-controlled files that git would execute.

    git-dumper downloads a .git directory from a server the operator does not
    control, so every byte in it is attacker-chosen. Several git config keys
    (core.fsmonitor, core.pager, core.sshCommand, filter.<name>.smudge, ...)
    and hooks run arbitrary commands as soon as git touches the repository.

    Rather than maintain a blocklist of dangerous config keys (fragile: git
    keeps adding keys that can run commands, and the filter/attributes vector
    needs no listed key at all), we rename every per-GIT_DIR config file and
    every hook out of the path where git would read or run it, so git falls
    back to safe defaults. The original bytes are kept with a `.disabled`
    suffix for manual inspection. This covers the root repository as well as
    nested submodule (.git/modules/*) and worktree (.git/worktrees/*) GIT_DIRs.

    Note: .gitattributes is deliberately left in place. It is ordinary tracked
    source the operator wants, and it cannot run anything on its own -- the
    smudge/clean command it names lives in config, which this function
    neutralizes.
    """
    config_paths = []
    hook_paths = []

    for dirpath, _, filenames in os.walk(git_dir):
        in_hooks_dir = os.path.basename(dirpath) == "hooks"
        for filename in filenames:
            if filename == "config":
                # A `config` file is a GIT_DIR config only at the root or
                # inside modules/worktrees; a stray tracked file named
                # "config" elsewhere is harmless, but renaming it is safe too.
                config_paths.append(os.path.join(dirpath, filename))
            elif in_hooks_dir and not filename.endswith(".sample"):
                # git never runs *.sample; any other hook file could execute.
                hook_paths.append(os.path.join(dirpath, filename))

    renamed = []
    for path in config_paths + hook_paths:
        target = path + ".disabled"
        try:
            os.replace(path, target)
            renamed.append(path)
        except OSError as e:
            printf(
                "Warning: could not disable '%s': %s\n",
                path,
                e,
                file=sys.stderr,
            )

    if renamed:
        printf(
            "[-] Disabled %d attacker-controlled file(s), renamed to *.disabled: %s\n",
            len(renamed),
            ", ".join(renamed),
        )


def index_escapes_output_dir(directory: str) -> list[str]:
    """Return the list of .git/index paths that would escape the output dir.

    git-dumper downloads .git/index verbatim from an untrusted server and then
    runs `git checkout .`, which writes each tracked blob to the path the index
    names. A crafted index can carry absolute or `../..` paths, so checkout
    writes files anywhere on the operator's machine (e.g. ~/.ssh/authorized_keys,
    a shell rc file). git refuses to *record* such a path, so it can only arrive
    through a downloaded index -- which is exactly what we have here.

    Paths are enumerated with `git ls-files -z`: that is git's own index reader,
    so it reports the same paths `git checkout .` will act on (verified: a
    `../../` entry shows up here and does escape on checkout). An entry is
    rejected when it is absolute, contains a `..` component, or resolves outside
    the output root. Must be called from the repository root (cwd == directory).
    Returns an empty list when the index is absent or entirely safe.
    """
    if not os.path.isfile(os.path.join(".git", "index")):
        return []

    try:
        output = subprocess.check_output(
            ["git", "ls-files", "-z"], stderr=subprocess.DEVNULL
        )
    except (subprocess.CalledProcessError, OSError) as e:
        # Can't enumerate the index -> can't prove checkout is safe.
        printf(
            "Warning: could not read .git/index (%s); treating as unsafe\n",
            e,
            file=sys.stderr,
        )
        return ["<unreadable index>"]

    root = os.path.realpath(directory)
    unsafe = []

    for raw in output.split(b"\x00"):
        if not raw:
            continue

        path = raw.decode("utf-8", "surrogateescape")
        components = path.replace("\\", "/").split("/")
        resolved = os.path.realpath(os.path.join(root, path))

        try:
            escapes = os.path.commonpath([resolved, root]) != root
        except ValueError:
            # Different drive on Windows, or mixed path kinds: not under root.
            escapes = True

        if os.path.isabs(path) or ".." in components or escapes:
            unsafe.append(path)

    return unsafe


def checkout_is_safe(directory: str) -> bool:
    """Decide whether `git checkout .` can be run against the dumped index.

    If the downloaded index names paths that escape the output directory, rename
    it to .git/index.disabled (so a later manual checkout can't fire it either)
    and return False. Returns True when checkout is safe. Call from the
    repository root (cwd == directory).
    """
    unsafe = index_escapes_output_dir(directory)
    if not unsafe:
        return True

    os.replace(
        os.path.join(".git", "index"), os.path.join(".git", "index.disabled")
    )
    printf(
        "error: refusing to run 'git checkout .': .git/index names %d path(s) "
        "that escape the output directory: %s\n"
        "The index was renamed to .git/index.disabled; .git is left intact for "
        "manual inspection.\n",
        len(unsafe),
        ", ".join(unsafe[:10]) + (" ..." if len(unsafe) > 10 else ""),
        file=sys.stderr,
    )
    return False


def fetch_git(
    url: str,
    directory: str,
    jobs: int,
    retry: int,
    timeout: int,
    http_headers: dict[str, str],
    branches: list[str] | None = None,
    client_cert_p12: str | None = None,
    client_cert_p12_password: str | None = None,
    method: str = "GET",
    any_status: bool = False,
) -> int:
    """Dump a git repository into the output directory"""

    assert os.path.isdir(directory), "%s is not a directory" % directory
    assert jobs >= 1, "invalid number of jobs"
    assert retry >= 1, "invalid number of retries"
    assert timeout >= 1, "invalid timeout"

    session = requests.Session()
    session.verify = False
    session.headers = CaseInsensitiveDict(http_headers)
    if client_cert_p12:
        session.mount(
            url,
            Pkcs12Adapter(
                pkcs12_filename=client_cert_p12,
                pkcs12_password=client_cert_p12_password,
            ),
        )
    else:
        session.mount(url, requests.adapters.HTTPAdapter(max_retries=retry))
    if os.listdir(directory):
        printf("Warning: Destination '%s' is not empty\n", directory)

    # find base url
    url = url.rstrip("/")
    if url.endswith("HEAD"):
        url = url[:-4]
    url = url.rstrip("/")
    if url.endswith(".git"):
        url = url[:-4]
    url = url.rstrip("/")

    # check for /.git/HEAD
    try:
        printf("[-] Testing %s/.git/HEAD ", url)
        response = session.request(
            method,
            "%s/.git/HEAD" % url,
            timeout=timeout,
            allow_redirects=False,
        )
    except Exception as e:
        printf("\nerror: Unable to connect to %s. Error: %s\n", url, e)
        return 1

    printf("[%d]\n", response.status_code)

    valid, error_message = verify_response(response, any_status)
    if not valid:
        printf(error_message, url, "/.git/HEAD", file=sys.stderr)
        return 1
    elif not re.match(r"^(ref:.*|[0-9a-f]{40}$)", response.text.strip()):
        printf(
            "error: %s/.git/HEAD is not a git HEAD file\n",
            url,
            file=sys.stderr,
        )
        return 1

    # set up environment to ensure proxy usage
    environment = os.environ.copy()
    configured_proxy = socks.getdefaultproxy()
    if configured_proxy is not None:
        proxy_type = configured_proxy[0]
        assert isinstance(proxy_type, int)
        proxy_types = ["http", "socks4h", "socks5h"]
        environment["ALL_PROXY"] = (
            f"http.proxy={proxy_types[proxy_type]}://"
            f"{configured_proxy[1]}:{configured_proxy[2]}"
        )

    # check for directory listing
    printf("[-] Testing %s/.git/ ", url)
    response = session.request(method, "%s/.git/" % url, allow_redirects=False)
    printf("[%d]\n", response.status_code)

    if (
        (response.status_code == 200 or any_status)
        and is_html(response)
        and "HEAD" in get_indexed_files(response, directory)
    ):
        printf("[-] Fetching .git recursively\n")
        process_tasks(
            [".git/", ".gitignore"],
            RecursiveDownloadWorker,
            jobs,
            args=(
                url,
                directory,
                retry,
                timeout,
                http_headers,
                client_cert_p12,
                client_cert_p12_password,
                method,
                any_status,
            ),
        )

        os.chdir(directory)

        printf("[-] Disabling attacker-controlled config and hooks\n")
        disable_unsafe_git_files(".git")

        if not checkout_is_safe("."):
            return 1

        printf("[-] Running git checkout .\n")
        subprocess.check_call(["git", "checkout", "."], env=environment)
        return 0

    # no directory listing
    printf("[-] Fetching common files\n")
    tasks = [
        ".gitignore",
        ".git/COMMIT_EDITMSG",
        ".git/description",
        ".git/hooks/applypatch-msg.sample",
        ".git/hooks/commit-msg.sample",
        ".git/hooks/post-commit.sample",
        ".git/hooks/post-receive.sample",
        ".git/hooks/post-update.sample",
        ".git/hooks/pre-applypatch.sample",
        ".git/hooks/pre-commit.sample",
        ".git/hooks/pre-push.sample",
        ".git/hooks/pre-rebase.sample",
        ".git/hooks/pre-receive.sample",
        ".git/hooks/prepare-commit-msg.sample",
        ".git/hooks/update.sample",
        ".git/index",
        ".git/info/exclude",
        ".git/objects/info/packs",
    ]
    process_tasks(
        tasks,
        DownloadWorker,
        jobs,
        args=(
            url,
            directory,
            retry,
            timeout,
            http_headers,
            client_cert_p12,
            client_cert_p12_password,
            method,
            any_status,
        ),
    )

    # find refs
    printf("[-] Finding refs/\n")
    tasks = [
        ".git/FETCH_HEAD",
        ".git/HEAD",
        ".git/ORIG_HEAD",
        ".git/config",
        ".git/info/refs",
        ".git/logs/HEAD",
        ".git/logs/refs/heads/main",
        ".git/logs/refs/heads/master",
        ".git/logs/refs/heads/staging",
        ".git/logs/refs/heads/production",
        ".git/logs/refs/heads/development",
        ".git/logs/refs/remotes/origin/HEAD",
        ".git/logs/refs/remotes/origin/main",
        ".git/logs/refs/remotes/origin/master",
        ".git/logs/refs/remotes/origin/staging",
        ".git/logs/refs/remotes/origin/production",
        ".git/logs/refs/remotes/origin/development",
        ".git/logs/refs/stash",
        ".git/packed-refs",
        ".git/refs/heads/main",
        ".git/refs/heads/master",
        ".git/refs/heads/staging",
        ".git/refs/heads/production",
        ".git/refs/heads/development",
        ".git/refs/remotes/origin/HEAD",
        ".git/refs/remotes/origin/main",
        ".git/refs/remotes/origin/master",
        ".git/refs/remotes/origin/staging",
        ".git/refs/remotes/origin/production",
        ".git/refs/remotes/origin/development",
        ".git/refs/stash",
        ".git/refs/wip/wtree/refs/heads/main",
        ".git/refs/wip/wtree/refs/heads/master",
        ".git/refs/wip/wtree/refs/heads/staging",
        ".git/refs/wip/wtree/refs/heads/production",
        ".git/refs/wip/wtree/refs/heads/development",
        ".git/refs/wip/index/refs/heads/main",
        ".git/refs/wip/index/refs/heads/master",
        ".git/refs/wip/index/refs/heads/staging",
        ".git/refs/wip/index/refs/heads/production",
        ".git/refs/wip/index/refs/heads/development",
    ]

    # include user-specified branches
    if branches:
        for branch in branches:
            if not re.match(r"^[A-Za-z0-9\-\._]+$", branch):
                printf("Warning: ignoring invalid branch name '%s'\n", branch)
                continue
            tasks.extend(
                [
                    f".git/logs/refs/heads/{branch}",
                    f".git/refs/heads/{branch}",
                    f".git/logs/refs/remotes/origin/{branch}",
                    f".git/refs/remotes/origin/{branch}",
                    f".git/refs/wip/wtree/refs/heads/{branch}",
                    f".git/refs/wip/index/refs/heads/{branch}",
                ]
            )

    process_tasks(
        tasks,
        FindRefsWorker,
        jobs,
        args=(
            url,
            directory,
            retry,
            timeout,
            http_headers,
            client_cert_p12,
            client_cert_p12_password,
            method,
            any_status,
        ),
    )

    # find packs
    printf("[-] Finding packs\n")
    tasks = []

    # use .git/objects/info/packs to find packs
    info_packs_path = os.path.join(
        directory, ".git", "objects", "info", "packs"
    )
    if os.path.exists(info_packs_path):
        with open(info_packs_path) as f:
            info_packs = f.read()

        for sha1 in re.findall(r"pack-([a-f0-9]{40})\.pack", info_packs):
            tasks.append(".git/objects/pack/pack-%s.idx" % sha1)
            tasks.append(".git/objects/pack/pack-%s.pack" % sha1)

    process_tasks(
        tasks,
        DownloadWorker,
        jobs,
        args=(
            url,
            directory,
            retry,
            timeout,
            http_headers,
            client_cert_p12,
            client_cert_p12_password,
            method,
            any_status,
        ),
    )

    # find objects
    printf("[-] Finding objects\n")
    objs: set[str] = set()
    packed_objs: set[str] = set()

    # .git/packed-refs, .git/info/refs, .git/refs/*, .git/logs/*
    files = [
        os.path.join(directory, ".git", "packed-refs"),
        os.path.join(directory, ".git", "info", "refs"),
        os.path.join(directory, ".git", "FETCH_HEAD"),
        os.path.join(directory, ".git", "ORIG_HEAD"),
    ]
    for dirpath, _, filenames in os.walk(
        os.path.join(directory, ".git", "refs")
    ):
        for filename in filenames:
            files.append(os.path.join(dirpath, filename))
    for dirpath, _, filenames in os.walk(
        os.path.join(directory, ".git", "logs")
    ):
        for filename in filenames:
            files.append(os.path.join(dirpath, filename))

    for filepath in files:
        if not os.path.exists(filepath):
            continue

        with open(filepath) as f:
            content = f.read()

        for obj_match in re.findall(r"(^|\s)([a-f0-9]{40})($|\s)", content):
            objs.add(obj_match[1])

    # use .git/index to find objects
    index_path = os.path.join(directory, ".git", "index")
    if os.path.exists(index_path):
        # A corrupt/garbage index (e.g. an error page saved via --any-status)
        # must not abort the whole dump; skip it and rely on other sources.
        try:
            index = dulwich.index.Index(index_path)

            for entry in index.iterobjects():
                objs.add(entry[1].decode())
        except Exception as e:
            printf(
                "[-] Skipping unparseable .git/index: %s\n",
                e,
                file=sys.stderr,
            )

    # use packs to find more objects to fetch, and objects that are packed
    pack_file_dir = os.path.join(directory, ".git", "objects", "pack")
    if os.path.isdir(pack_file_dir):
        for filename in os.listdir(pack_file_dir):
            if filename.startswith("pack-") and filename.endswith(".pack"):
                pack_data_path = os.path.join(pack_file_dir, filename)
                pack_idx_path = os.path.join(
                    pack_file_dir, filename[:-5] + ".idx"
                )
                # A corrupt pack/idx (e.g. an error page saved via --any-status)
                # must not abort the dump; skip it and continue.
                try:
                    pack_data = dulwich.pack.PackData(
                        pack_data_path,
                        object_format=dulwich.object_format.DEFAULT_OBJECT_FORMAT,
                    )
                    pack_idx = dulwich.pack.load_pack_index(
                        pack_idx_path,
                        object_format=dulwich.object_format.DEFAULT_OBJECT_FORMAT,
                    )
                    pack = dulwich.pack.Pack.from_objects(pack_data, pack_idx)

                    for obj_file in pack.iterobjects():
                        packed_objs.add(obj_file.sha().hexdigest())
                        objs |= set(get_referenced_sha1(obj_file))
                except Exception as e:
                    printf(
                        "[-] Skipping unparseable pack %s: %s\n",
                        filename,
                        e,
                        file=sys.stderr,
                    )

    # fetch all objects
    printf("[-] Fetching objects\n")
    process_tasks(
        objs,
        FindObjectsWorker,
        jobs,
        args=(
            url,
            directory,
            retry,
            timeout,
            http_headers,
            client_cert_p12,
            client_cert_p12_password,
            method,
            any_status,
        ),
        tasks_done=packed_objs,
    )

    # git checkout
    os.chdir(directory)
    disable_unsafe_git_files(".git")

    if not checkout_is_safe("."):
        return 1

    printf("[-] Running git checkout .\n")
    # ignore errors
    subprocess.call(
        ["git", "checkout", "."],
        stderr=open(os.devnull, "wb"),
        env=environment,
    )

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        usage="git-dumper [options] URL DIR",
        description="Dump a git repository from a website.",
    )
    parser.add_argument("url", metavar="URL", help="url")
    parser.add_argument("directory", metavar="DIR", help="output directory")
    parser.add_argument("--proxy", help="use the specified proxy")
    parser.add_argument(
        "-X",
        "--method",
        type=str,
        default="GET",
        help="HTTP method to use for all requests (e.g. GET, POST)",
    )
    parser.add_argument(
        "--any-status",
        action="store_true",
        help="accept any HTTP status code as long as the body is non-empty "
        "and not HTML (e.g. targets that return 500 but still serve content)",
    )
    parser.add_argument(
        "--client-cert-p12", help="client certificate in PKCS#12"
    )
    parser.add_argument(
        "--client-cert-p12-password",
        help="password for the client certificate",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=10,
        help="number of simultaneous requests",
    )
    parser.add_argument(
        "-r",
        "--retry",
        type=int,
        default=3,
        help="number of request attempts before giving up",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=int,
        default=3,
        help="maximum time in seconds before giving up",
    )
    parser.add_argument(
        "-u",
        "--user-agent",
        type=str,
        default="Mozilla/5.0 (Windows NT 10.0; rv:78.0) Gecko/20100101 Firefox/78.0",
        help="user-agent to use for requests",
    )
    parser.add_argument(
        "-H",
        "--header",
        type=str,
        action="append",
        help="additional http headers, e.g `NAME=VALUE`",
    )
    parser.add_argument(
        "-b",
        "--branch",
        dest="branches",
        action="append",
        help="additional branch names to check for, e.g. `-b dev -b prod`. The default branches (`main`, `master`, `staging`, `production`, `development`) are always checked.",
    )
    args = parser.parse_args()

    # method
    args.method = args.method.upper()

    # jobs
    if args.jobs < 1:
        parser.error("invalid number of jobs, got `%d`" % args.jobs)

    # retry
    if args.retry < 1:
        parser.error("invalid number of retries, got `%d`" % args.retry)

    # timeout
    if args.timeout < 1:
        parser.error("invalid timeout, got `%d`" % args.timeout)

    # header
    http_headers = {"User-Agent": args.user_agent}
    if args.header:
        for header in args.header:
            tokens = header.split("=", maxsplit=1)
            if len(tokens) != 2:
                parser.error(
                    "http header must have the form NAME=VALUE, got `%s`"
                    % header
                )
            name, value = tokens
            http_headers[name.strip()] = value.strip()

    # proxy
    if args.proxy:
        proxy_valid = False

        for pattern, proxy_type in [
            (r"^socks5:(.*):(\d+)$", socks.PROXY_TYPE_SOCKS5),
            (r"^socks4:(.*):(\d+)$", socks.PROXY_TYPE_SOCKS4),
            (r"^http://(.*):(\d+)$", socks.PROXY_TYPE_HTTP),
            (r"^(.*):(\d+)$", socks.PROXY_TYPE_SOCKS5),
        ]:
            m = re.match(pattern, args.proxy)
            if m:
                socks.setdefaultproxy(proxy_type, m.group(1), int(m.group(2)))
                socket.socket = socks.socksocket
                proxy_valid = True
                break

        if not proxy_valid:
            parser.error("invalid proxy, got `%s`" % args.proxy)

    # output directory
    if not os.path.exists(args.directory):
        os.makedirs(args.directory)

    if not os.path.isdir(args.directory):
        parser.error("`%s` is not a directory" % args.directory)

    # client certificate
    if args.client_cert_p12:
        if not os.path.exists(args.client_cert_p12):
            parser.error(
                "client certificate `%s` does not exist" % args.client_cert_p12
            )

        if not os.path.isfile(args.client_cert_p12):
            parser.error(
                "client certificate `%s` is not a file" % args.client_cert_p12
            )

        if args.client_cert_p12_password is None:
            parser.error("client certificate password is required")

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # fetch everything
    sys.exit(
        fetch_git(
            args.url,
            args.directory,
            args.jobs,
            args.retry,
            args.timeout,
            http_headers,
            args.branches,
            args.client_cert_p12,
            args.client_cert_p12_password,
            args.method,
            args.any_status,
        )
    )


if __name__ == "__main__":
    main()
