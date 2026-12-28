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
import zlib
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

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


def printf(msg: str, *, file: TextIO = sys.stdout) -> None:
    file.write(msg)
    file.flush()


def is_html(response: requests.Response) -> bool:
    """Return True if the response is a HTML webpage"""
    return (
        "Content-Type" in response.headers
        and "text/html" in response.headers["Content-Type"].lower()
    )


def normalized_name(name: str) -> str:
    """Return `name` as a case-insensitive filesystem would see it.

    The macOS and Windows defaults fold case, and Windows also strips
    trailing dots and spaces and treats `name:stream` as an alternate
    data stream of `name`. So `CONFIG`, `config.` and `config::$DATA`
    can all name the file git reads as `.git/config`, and a check that
    only matches the canonical spelling is bypassed by renaming.
    """
    base = name.split(":", 1)[0]
    # Strip trailing dots/spaces, but keep "." and ".." themselves:
    # ".. " still names the parent directory on Windows.
    while base not in (".", "..") and base[-1:] in (".", " "):
        base = base[:-1]
    return base.lower()


def is_safe_path(path: str, directory: Path) -> bool:
    """Return True if writing attacker-controlled `path` stays in `directory`.

    Reject absolute paths and any `..` component. Backslashes are normalized to
    `/` first: on POSIX `..\\..\\x` is one filename, but it escapes on Windows.
    """
    normalized = path.replace("\\", "/")

    if ntpath.isabs(path) or normalized.startswith("/"):
        return False

    if ".." in [normalized_name(part) for part in normalized.split("/")]:
        return False

    root = directory.resolve()
    target = root.joinpath(*normalized.split("/")).resolve()
    return target.is_relative_to(root)


def get_indexed_files(text: str, directory: Path) -> list[str]:
    """Return all the files in the directory index webpage"""
    html = bs4.BeautifulSoup(text, "html.parser")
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


def _parse_content_length(value: str) -> int | None:
    """Parse a Content-Length header, or return None if it is malformed.

    The header is attacker-controlled: a non-numeric or negative value must
    reject the response, not crash the run with ValueError.
    """
    try:
        length = int(value)
    except ValueError:
        return None
    return length if length >= 0 else None


def read_response_capped(
    response: requests.Response, max_response_bytes: int
) -> bytes | None:
    """Read a response body, or return None if it exceeds the byte limit.

    The request budget caps how many requests a malicious server can make
    us issue, but not how large each response is: without a byte limit a
    single endless (or trickling) body fills memory or disk. A limit
    <= 0 means unlimited.
    """
    chunks = []
    total = 0
    for chunk in response.iter_content(4096):
        if not chunk:
            continue
        total += len(chunk)
        if 0 < max_response_bytes < total:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def write_response_capped(
    response: requests.Response, target: Path, max_response_bytes: int
) -> bool:
    """Stream a response body to `target`, enforcing the byte limit.

    Returns False (and removes the partial file, so a later run does not
    mistake it for a complete download) if the limit is exceeded.
    """
    total = 0
    with target.open("wb") as f:
        for chunk in response.iter_content(4096):
            if not chunk:
                continue
            total += len(chunk)
            if 0 < max_response_bytes < total:
                break
            f.write(chunk)
        else:
            return True
    target.unlink(missing_ok=True)
    return False


def verify_response(
    response: requests.Response,
    any_status: bool = False,
    max_response_bytes: int = 0,
) -> str | None:
    """Return None if the response is valid, otherwise a short phrase
    describing why it was rejected."""
    if not any_status and response.status_code != 200:
        return f"responded with status code {response.status_code}"

    if "Content-Length" in response.headers:
        content_length = _parse_content_length(
            response.headers["Content-Length"]
        )
        if content_length is None:
            return "responded with an invalid Content-Length"
        if content_length == 0:
            return "responded with a zero-length body"
        if 0 < max_response_bytes < content_length:
            return (
                "responded with a body larger than the "
                f"{max_response_bytes}-byte limit"
            )

    if is_html(response):
        return "responded with HTML"

    return None


def create_intermediate_dirs(path: Path) -> None:
    """Create the parent directories of `path`, if necessary"""
    path.parent.mkdir(parents=True, exist_ok=True)


def get_referenced_sha1(obj_file: dulwich.objects.ShaFile) -> list[str]:
    """Return all the referenced SHA1 in the given object file"""
    match obj_file:
        case dulwich.objects.Commit():
            return [obj_file.tree.decode()] + [
                parent.decode() for parent in obj_file.parents
            ]
        case dulwich.objects.Tree():
            return [item.sha.decode() for item in obj_file.iteritems()]
        case dulwich.objects.Tag():
            # Follow the tagged object: an annotated tag may be the only
            # reference to its commit (no branch, no peeled packed-refs
            # line), and returning [] would leave that commit unfetched.
            return [obj_file.object[1].decode()]
        case dulwich.objects.Blob():
            return []
        case _:
            # Raise, do not sys.exit: this runs in a worker process, and a
            # worker that exits leaves process_tasks waiting forever for a
            # result that will never arrive.
            raise ValueError(f"unexpected object type: {obj_file!r}")


@dataclass(frozen=True)
class WorkerArgs:
    """Immutable configuration shared by every worker in a run."""

    url: str
    directory: Path
    retry: int
    timeout: int
    http_headers: dict[str, str]
    client_cert_p12: str | None = None
    client_cert_p12_password: str | None = None
    method: str = "GET"
    any_status: bool = False
    max_response_bytes: int = 1024 * 1024 * 1024


@dataclass
class RequestBudget:
    """Caps the total number of requests issued over a whole run.

    A malicious server can return directory listings or git objects that
    reference ever more paths/SHA1s, so the task queue never drains. This
    bounds the total work: once the limit is reached, no new task is admitted
    and `exhausted` records that the dump was cut short. A limit <= 0 means
    unlimited.
    """

    limit: int
    used: int = 0
    exhausted: bool = False

    def admit(self) -> bool:
        """Reserve one request, or return False if the budget is spent."""
        if self.limit > 0 and self.used >= self.limit:
            self.exhausted = True
            return False
        self.used += 1
        return True


class Worker(multiprocessing.Process):
    """Worker for process_tasks"""

    def __init__(
        self,
        pending_tasks: multiprocessing.Queue[str | None],
        tasks_done: multiprocessing.Queue[list[str]],
        args: WorkerArgs,
    ) -> None:
        super().__init__()
        self.daemon = True
        self.pending_tasks = pending_tasks
        self.tasks_done = tasks_done
        self.args = args

    def run(self) -> None:
        # initialize process
        self.init(self.args)

        # fetch and do tasks
        while True:
            task = self.pending_tasks.get(block=True)

            if task is None:  # end signal
                return

            try:
                result = self.do_task(task, self.args)
            except Exception:
                printf(f"Task {task} raised exception:\n", file=sys.stderr)
                traceback.print_exc()
                result = []

            assert isinstance(result, list), (
                "do_task() should return a list of tasks"
            )

            self.tasks_done.put(result)

    def init(self, args: WorkerArgs) -> None:
        raise NotImplementedError

    def do_task(self, task: str, /, args: WorkerArgs) -> list[str]:
        raise NotImplementedError


def process_tasks(
    initial_tasks: Iterable[str],
    worker: type[Worker],
    jobs: int,
    args: WorkerArgs,
    budget: RequestBudget,
    tasks_done: set[str] | None = None,
) -> None:
    """Process tasks in parallel"""

    if not initial_tasks:
        return

    tasks_seen = set(tasks_done) if tasks_done else set()
    pending_tasks: multiprocessing.Queue[str | None] = multiprocessing.Queue()
    done_queue: multiprocessing.Queue[list[str]] = multiprocessing.Queue()
    num_pending_tasks = 0

    # add all initial tasks in the queue
    for task in initial_tasks:
        assert task is not None

        if task not in tasks_seen:
            if not budget.admit():
                break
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
                # Keep draining already-queued work even once the budget is
                # spent; just stop admitting anything new.
                if not budget.admit():
                    continue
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

    def init(self, args: WorkerArgs) -> None:
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers = CaseInsensitiveDict(args.http_headers)
        if args.client_cert_p12:
            self.session.mount(
                args.url,
                Pkcs12Adapter(
                    pkcs12_filename=args.client_cert_p12,
                    pkcs12_password=args.client_cert_p12_password,
                ),
            )
        else:
            self.session.mount(
                args.url,
                requests.adapters.HTTPAdapter(max_retries=args.retry),
            )

    def do_task(self, filepath: str, /, args: WorkerArgs) -> list[str]:
        target = args.directory / filepath
        if target.is_file():
            printf(f"[-] Already downloaded {args.url}/{filepath}\n")
            return []

        with closing(
            self.session.request(
                args.method,
                f"{args.url}/{filepath}",
                allow_redirects=False,
                stream=True,
                timeout=args.timeout,
            )
        ) as response:
            printf(
                f"[-] Fetching {args.url}/{filepath} "
                f"[{response.status_code}]\n"
            )

            error = verify_response(
                response, args.any_status, args.max_response_bytes
            )
            if error is not None:
                printf(
                    f"[-] {args.url}/{filepath} {error}\n",
                    file=sys.stderr,
                )
                return []

            create_intermediate_dirs(target)

            if not write_response_capped(
                response, target, args.max_response_bytes
            ):
                printf(
                    f"[-] {args.url}/{filepath} exceeded the "
                    f"{args.max_response_bytes}-byte limit; "
                    f"re-run with a larger '--max-response-bytes'\n",
                    file=sys.stderr,
                )
            return []


class RecursiveDownloadWorker(DownloadWorker):
    """Download a directory recursively"""

    def do_task(self, filepath: str, /, args: WorkerArgs) -> list[str]:
        target = args.directory / filepath
        if target.is_file():
            printf(f"[-] Already downloaded {args.url}/{filepath}\n")
            return []

        with closing(
            self.session.request(
                args.method,
                f"{args.url}/{filepath}",
                allow_redirects=False,
                stream=True,
                timeout=args.timeout,
            )
        ) as response:
            printf(
                f"[-] Fetching {args.url}/{filepath} "
                f"[{response.status_code}]\n"
            )

            if (
                response.status_code in (301, 302)
                and "Location" in response.headers
                and response.headers["Location"].endswith(filepath + "/")
            ):
                return [filepath + "/"]

            if filepath.endswith("/"):  # directory index
                if not is_html(response):
                    printf(
                        f"[-] {args.url}/{filepath} is not a "
                        f"directory index\n",
                        file=sys.stderr,
                    )
                    return []

                body = read_response_capped(response, args.max_response_bytes)
                if body is None:
                    printf(
                        f"[-] {args.url}/{filepath} exceeded the "
                        f"{args.max_response_bytes}-byte limit\n",
                        file=sys.stderr,
                    )
                    return []

                return [
                    filepath + filename
                    for filename in get_indexed_files(
                        body.decode("utf-8", "replace"),
                        args.directory,
                    )
                ]
            else:  # file
                error = verify_response(
                    response, args.any_status, args.max_response_bytes
                )
                if error is not None:
                    printf(
                        f"[-] {args.url}/{filepath} {error}\n",
                        file=sys.stderr,
                    )
                    return []

                create_intermediate_dirs(target)

                if not write_response_capped(
                    response, target, args.max_response_bytes
                ):
                    printf(
                        f"[-] {args.url}/{filepath} exceeded the "
                        f"{args.max_response_bytes}-byte limit; "
                        f"re-run with a larger "
                        f"'--max-response-bytes'\n",
                        file=sys.stderr,
                    )
                return []


class FindRefsWorker(DownloadWorker):
    """Find refs/"""

    def do_task(self, filepath: str, /, args: WorkerArgs) -> list[str]:
        with closing(
            self.session.request(
                args.method,
                f"{args.url}/{filepath}",
                allow_redirects=False,
                stream=True,
                timeout=args.timeout,
            )
        ) as response:
            printf(
                f"[-] Fetching {args.url}/{filepath} "
                f"[{response.status_code}]\n"
            )

            error = verify_response(
                response, args.any_status, args.max_response_bytes
            )
            if error is not None:
                printf(
                    f"[-] {args.url}/{filepath} {error}\n",
                    file=sys.stderr,
                )
                return []

            body = read_response_capped(response, args.max_response_bytes)
            if body is None:
                printf(
                    f"[-] {args.url}/{filepath} exceeded the "
                    f"{args.max_response_bytes}-byte limit\n",
                    file=sys.stderr,
                )
                return []

            text = body.decode(response.encoding or "utf-8", "replace")

            target = args.directory / filepath
            create_intermediate_dirs(target)

            with target.open("w") as f:
                f.write(text)

            # find refs
            tasks = []

            for ref_match in re.findall(
                r"(refs(/[a-zA-Z0-9\-\.\_\*]+)+)", text
            ):
                ref = ref_match[0]
                if not ref.endswith("*") and is_safe_path(ref, args.directory):
                    tasks.append(f".git/{ref}")
                    tasks.append(f".git/logs/{ref}")

            return tasks


class FindObjectsWorker(DownloadWorker):
    """Find objects"""

    def do_task(self, obj: str, /, args: WorkerArgs) -> list[str]:
        filepath = f".git/objects/{obj[:2]}/{obj[2:]}"
        target = args.directory / filepath

        # A loose object is only usable if it parses and hashes to the
        # SHA it was fetched under. A corrupt file (an error page saved
        # via --any-status, a truncated download, garbage served with a
        # 200) must not be kept: it would poison every re-run, which
        # would report "already downloaded" and fail to parse it again,
        # so the objects it references would never be fetched. Delete
        # and re-fetch once; if the fresh copy is also unusable, delete
        # it too and report instead of raising into the worker loop.
        downloaded = False
        while True:
            if target.is_file():
                if not downloaded:
                    printf(f"[-] Already downloaded {args.url}/{filepath}\n")
                # Only established corruption (unparseable object,
                # empty file, bad zlib stream) or a hash mismatch
                # justifies deleting the file. Any other failure --
                # permission errors, an unexpected object type while
                # walking references, a dulwich bug -- must not
                # destroy a possibly valid object, so it propagates
                # to the worker loop, which reports it.
                try:
                    obj_file = dulwich.objects.ShaFile.from_path(str(target))
                except (
                    dulwich.objects.ObjectFormatException,
                    dulwich.objects.EmptyFileException,
                    zlib.error,
                ) as e:
                    unusable = str(e)
                else:
                    if obj_file.id.decode() == obj:
                        return get_referenced_sha1(obj_file)
                    unusable = (
                        f"object hashes to {obj_file.id.decode()}, not {obj}"
                    )
                printf(
                    f"[-] {args.url}/{filepath} is not a usable object "
                    f"({unusable}); removing it\n",
                    file=sys.stderr,
                )
                target.unlink(missing_ok=True)
                if downloaded:
                    return []
                downloaded = True
                continue

            downloaded = True
            with closing(
                self.session.request(
                    args.method,
                    f"{args.url}/{filepath}",
                    allow_redirects=False,
                    stream=True,
                    timeout=args.timeout,
                )
            ) as response:
                printf(
                    f"[-] Fetching {args.url}/{filepath} "
                    f"[{response.status_code}]\n"
                )

                error = verify_response(
                    response, args.any_status, args.max_response_bytes
                )
                if error is not None:
                    printf(
                        f"[-] {args.url}/{filepath} {error}\n",
                        file=sys.stderr,
                    )
                    return []

                create_intermediate_dirs(target)

                if not write_response_capped(
                    response, target, args.max_response_bytes
                ):
                    printf(
                        f"[-] {args.url}/{filepath} exceeded the "
                        f"{args.max_response_bytes}-byte limit; "
                        f"re-run with a larger "
                        f"'--max-response-bytes'\n",
                        file=sys.stderr,
                    )
                    return []


def disable_unsafe_git_files(git_dir: Path = Path(".git")) -> None:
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

    Also renamed: `commondir` and `objects/info/{,http-}alternates`.
    A downloaded `commondir` redirects git to another GIT_DIR on the
    operator's disk (whose config/hooks were never neutralized), and
    alternates make git read objects from attacker-chosen local paths
    or URLs; neither is needed to inspect the dump.

    Note: .gitattributes is deliberately left in place. It is ordinary tracked
    source the operator wants, and it cannot run anything on its own -- the
    smudge/clean command it names lives in config, which this function
    neutralizes.
    """
    config_paths = []
    hook_paths = []

    for path in git_dir.rglob("*"):
        if not path.is_file():
            continue
        if normalized_name(path.name) in (
            "config",
            "config.worktree",
            "commondir",
        ) or (
            normalized_name(path.name) in ("alternates", "http-alternates")
            and normalized_name(path.parent.name) == "info"
            and normalized_name(path.parent.parent.name) == "objects"
        ):
            # A `config` file is a GIT_DIR config only at the root or
            # inside modules/worktrees; a stray tracked file named
            # "config" elsewhere is harmless, but renaming it is safe too.
            # Match case-insensitively: on a case-insensitive filesystem
            # a downloaded `CONFIG` is the config git reads, and
            # `config.worktree` is read the same way when the
            # worktree-config extension is on.
            config_paths.append(path)
        elif normalized_name(path.parent.name) == "hooks" and not (
            normalized_name(path.name).endswith(".sample")
        ):
            # git never runs *.sample; any other hook file could execute.
            # The hooks directory is matched case-insensitively for the
            # same reason as the config file above.
            hook_paths.append(path)

    renamed = []
    for path in config_paths + hook_paths:
        target = path.with_name(path.name + ".disabled")
        try:
            path.replace(target)
            renamed.append(str(path))
        except OSError as e:
            printf(
                f"Warning: could not disable '{path}': {e}\n",
                file=sys.stderr,
            )

    if renamed:
        printf(
            f"[-] Disabled {len(renamed)} attacker-controlled file(s), "
            f"renamed to *.disabled: {', '.join(renamed)}\n"
        )


def unsafe_index_paths(directory: Path) -> list[str]:
    """Return the list of .git/index paths that are unsafe to check out.

    git-dumper downloads .git/index verbatim from an untrusted server and then
    runs `git checkout .`, which writes each tracked blob to the path the index
    names. A crafted index can carry absolute or `../..` paths, so checkout
    writes files anywhere on the operator's machine (e.g. ~/.ssh/authorized_keys,
    a shell rc file). git refuses to *record* such a path, so it can only arrive
    through a downloaded index -- which is exactly what we have here.

    Two distinct dangers are rejected here:

    1. Paths that escape the output root (absolute, a `..` component, or a
       resolved target outside the root) -- checkout would write outside the
       dump directory entirely.

    2. Paths that resolve *inside* the git directory (`.git/...`). No legitimate
       working-tree file lives there, but a crafted entry named e.g.
       `.git/config`, `.git/hooks/pre-commit` or `.git/modules/x/config` would
       be written by checkout -- resurrecting exactly the attacker-controlled
       config and hooks that disable_unsafe_git_files() just neutralized, and
       re-arming command execution. git's own `.git`-component protection does
       block most of these, but it is fragile across filesystems (case-folding,
       `.gIt`, trailing dot/space, `git~1`), so we refuse them ourselves.

    Paths are enumerated with `git ls-files -z`: that is git's own index reader,
    so it reports the same paths `git checkout .` will act on (verified: a
    `../../` entry shows up here and does escape on checkout). Must be called
    from the repository root (cwd == directory). Returns an empty list when the
    index is absent or entirely safe.
    """
    if not Path(".git", "index").is_file():
        return []

    try:
        output = subprocess.check_output(
            ["git", "ls-files", "-z"], stderr=subprocess.DEVNULL
        )
    except (subprocess.CalledProcessError, OSError) as e:
        # Can't enumerate the index -> can't prove checkout is safe.
        printf(
            f"Warning: could not read .git/index ({e}); treating as unsafe\n",
            file=sys.stderr,
        )
        return ["<unreadable index>"]

    root = directory.resolve()
    git_dir = (root / ".git").resolve()
    unsafe = []

    for raw in output.split(b"\x00"):
        if not raw:
            continue

        path = raw.decode("utf-8", "surrogateescape")
        components = [
            normalized_name(part)
            for part in path.replace("\\", "/").split("/")
        ]
        resolved = root.joinpath(path).resolve()
        escapes = not resolved.is_relative_to(root)
        in_git_dir = (
            resolved == git_dir
            or resolved.is_relative_to(git_dir)
            # `.GIT/config` resolves inside .git only on a filesystem
            # that folds case; refuse the component by name so the
            # check does not depend on resolve() canonicalizing it.
            or ".git" in components
        )

        if os.path.isabs(path) or ".." in components or escapes or in_git_dir:
            unsafe.append(path)

    return unsafe


def checkout_is_safe(directory: Path) -> bool:
    """Decide whether `git checkout .` can be run against the dumped index.

    If the downloaded index names paths that escape the output directory or that
    land inside .git (which would resurrect the config/hooks neutralized by
    disable_unsafe_git_files), rename it to .git/index.disabled (so a later
    manual checkout can't fire it either) and return False. Returns True when
    checkout is safe. Call from the repository root (cwd == directory).
    """
    unsafe = unsafe_index_paths(directory)
    if not unsafe:
        return True

    Path(".git", "index").replace(Path(".git", "index.disabled"))
    listed = ", ".join(unsafe[:10]) + (" ..." if len(unsafe) > 10 else "")
    printf(
        f"error: refusing to run 'git checkout .': .git/index names "
        f"{len(unsafe)} path(s) that escape the output directory or write "
        f"inside .git: {listed}\n"
        "The index was renamed to .git/index.disabled; .git is left intact "
        "for manual inspection.\n",
        file=sys.stderr,
    )
    return False


def warn_if_budget_exhausted(budget: RequestBudget) -> None:
    """Warn that the dump was cut short by the request budget, if it was."""
    if not budget.exhausted:
        return

    printf(
        f"\nWarning: stopped after reaching the request budget of "
        f"{budget.limit} requests, so the dump is likely incomplete. "
        f"Re-run with a larger '--budget N' (or '--budget 0' for no limit) "
        f"to fetch the rest.\n",
        file=sys.stderr,
    )


def fetch_git(
    url: str,
    directory: Path,
    jobs: int,
    retry: int,
    timeout: int,
    http_headers: dict[str, str],
    branches: list[str] | None = None,
    client_cert_p12: str | None = None,
    client_cert_p12_password: str | None = None,
    method: str = "GET",
    any_status: bool = False,
    max_requests: int = 10000,
    max_response_bytes: int = 1024 * 1024 * 1024,
) -> int:
    """Dump a git repository into the output directory"""

    assert directory.is_dir(), f"{directory} is not a directory"
    assert jobs >= 1, "invalid number of jobs"
    assert retry >= 1, "invalid number of retries"
    assert timeout >= 1, "invalid timeout"
    assert max_response_bytes >= 0, "invalid max response bytes"

    budget = RequestBudget(max_requests)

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
    if any(directory.iterdir()):
        printf(f"Warning: Destination '{directory}' is not empty\n")

    # find base url
    url = url.rstrip("/")
    url = url.removesuffix("HEAD").rstrip("/")
    url = url.removesuffix(".git").rstrip("/")

    worker_args = WorkerArgs(
        url,
        directory,
        retry,
        timeout,
        http_headers,
        client_cert_p12,
        client_cert_p12_password,
        method,
        any_status,
        max_response_bytes,
    )

    # check for /.git/HEAD
    try:
        printf(f"[-] Testing {url}/.git/HEAD ")
        response = session.request(
            method,
            f"{url}/.git/HEAD",
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
    except Exception as e:
        printf(f"\nerror: Unable to connect to {url}. Error: {e}\n")
        return 1

    with closing(response):
        printf(f"[{response.status_code}]\n")

        error = verify_response(response, any_status, max_response_bytes)
        if error is not None:
            printf(
                f"[-] {url}/.git/HEAD {error}\n",
                file=sys.stderr,
            )
            return 1

        head_body = read_response_capped(response, max_response_bytes)
        if head_body is None:
            printf(
                f"[-] {url}/.git/HEAD exceeded the "
                f"{max_response_bytes}-byte limit\n",
                file=sys.stderr,
            )
            return 1

        head_text = head_body.decode("utf-8", "replace")

    if not re.match(r"^(ref:.*|[0-9a-f]{40}$)", head_text.strip()):
        printf(
            f"error: {url}/.git/HEAD is not a git HEAD file\n",
            file=sys.stderr,
        )
        return 1

    # set up environment to ensure proxy usage
    environment = os.environ.copy()
    configured_proxy = socks.getdefaultproxy()
    if configured_proxy is not None:
        proxy_type = configured_proxy[0]
        assert isinstance(proxy_type, int)
        proxy_schemes = {
            socks.PROXY_TYPE_SOCKS4: "socks4h",
            socks.PROXY_TYPE_SOCKS5: "socks5h",
            socks.PROXY_TYPE_HTTP: "http",
        }
        credentials = ""
        if configured_proxy[4]:
            credentials = urllib.parse.quote(configured_proxy[4], safe="")
            if configured_proxy[5]:
                credentials += ":" + urllib.parse.quote(
                    configured_proxy[5], safe=""
                )
            credentials += "@"
        environment["ALL_PROXY"] = (
            f"http.proxy={proxy_schemes[proxy_type]}://{credentials}"
            f"{configured_proxy[1]}:{configured_proxy[2]}"
        )

    # check for directory listing
    printf(f"[-] Testing {url}/.git/ ")
    with closing(
        session.request(
            method,
            f"{url}/.git/",
            allow_redirects=False,
            stream=True,
            timeout=timeout,
        )
    ) as response:
        printf(f"[{response.status_code}]\n")
        listing_text = None
        if (response.status_code == 200 or any_status) and is_html(response):
            listing_body = read_response_capped(response, max_response_bytes)
            if listing_body is not None:
                listing_text = listing_body.decode("utf-8", "replace")

        has_listing = listing_text is not None and "HEAD" in get_indexed_files(
            listing_text, directory
        )

    if has_listing:
        printf("[-] Fetching .git recursively\n")
        process_tasks(
            [".git/", ".gitignore"],
            RecursiveDownloadWorker,
            jobs,
            args=worker_args,
            budget=budget,
        )

        os.chdir(directory)

        printf("[-] Disabling attacker-controlled config and hooks\n")
        disable_unsafe_git_files()

        if not checkout_is_safe(Path(".")):
            return 1

        warn_if_budget_exhausted(budget)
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
    process_tasks(tasks, DownloadWorker, jobs, args=worker_args, budget=budget)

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
                printf(f"Warning: ignoring invalid branch name '{branch}'\n")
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

    process_tasks(tasks, FindRefsWorker, jobs, args=worker_args, budget=budget)

    # find packs
    printf("[-] Finding packs\n")
    tasks = []

    # use .git/objects/info/packs to find packs
    info_packs_path = directory / ".git" / "objects" / "info" / "packs"
    if info_packs_path.exists():
        info_packs = info_packs_path.read_text(errors="replace")

        for sha1 in re.findall(r"pack-([a-f0-9]{40})\.pack", info_packs):
            tasks.append(f".git/objects/pack/pack-{sha1}.idx")
            tasks.append(f".git/objects/pack/pack-{sha1}.pack")

    process_tasks(tasks, DownloadWorker, jobs, args=worker_args, budget=budget)

    # find objects
    printf("[-] Finding objects\n")
    objs: set[str] = set()
    packed_objs: set[str] = set()

    # .git/packed-refs, .git/info/refs, .git/refs/*, .git/logs/*
    files = [
        directory / ".git" / "packed-refs",
        directory / ".git" / "info" / "refs",
        directory / ".git" / "FETCH_HEAD",
        directory / ".git" / "ORIG_HEAD",
    ]
    for base in (directory / ".git" / "refs", directory / ".git" / "logs"):
        if base.is_dir():
            files.extend(p for p in base.rglob("*") if p.is_file())

    for filepath in files:
        if not filepath.exists():
            continue

        content = filepath.read_text(errors="replace")

        for obj_match in re.findall(r"(^|\s)([a-f0-9]{40})($|\s)", content):
            objs.add(obj_match[1])

    # use .git/index to find objects
    index_path = directory / ".git" / "index"
    if index_path.exists():
        # A corrupt/garbage index (e.g. an error page saved via --any-status)
        # must not abort the whole dump; skip it and rely on other sources.
        try:
            index = dulwich.index.Index(str(index_path))

            for entry in index.iterobjects():
                objs.add(entry[1].decode())
        except Exception as e:
            printf(
                f"[-] Skipping unparseable .git/index: {e}\n",
                file=sys.stderr,
            )

    # use packs to find more objects to fetch, and objects that are packed
    pack_file_dir = directory / ".git" / "objects" / "pack"
    if pack_file_dir.is_dir():
        for pack_path in pack_file_dir.iterdir():
            if pack_path.name.startswith("pack-") and pack_path.suffix == (
                ".pack"
            ):
                pack_idx_path = pack_path.with_suffix(".idx")
                # A corrupt pack/idx (e.g. an error page saved via --any-status)
                # must not abort the dump; skip it and continue.
                try:
                    pack_data = dulwich.pack.PackData(
                        str(pack_path),
                        object_format=dulwich.object_format.DEFAULT_OBJECT_FORMAT,
                    )
                    pack_idx = dulwich.pack.load_pack_index(
                        str(pack_idx_path),
                        object_format=dulwich.object_format.DEFAULT_OBJECT_FORMAT,
                    )
                    pack = dulwich.pack.Pack.from_objects(pack_data, pack_idx)

                    for obj_file in pack.iterobjects():
                        packed_objs.add(obj_file.sha().hexdigest())
                        objs |= set(get_referenced_sha1(obj_file))
                except Exception as e:
                    printf(
                        f"[-] Skipping unparseable pack {pack_path.name}: "
                        f"{e}\n",
                        file=sys.stderr,
                    )

    # fetch all objects
    printf("[-] Fetching objects\n")
    process_tasks(
        objs,
        FindObjectsWorker,
        jobs,
        args=worker_args,
        budget=budget,
        tasks_done=packed_objs,
    )

    # git checkout
    os.chdir(directory)
    disable_unsafe_git_files()

    if not checkout_is_safe(Path(".")):
        return 1

    warn_if_budget_exhausted(budget)
    printf("[-] Running git checkout .\n")
    # ignore errors
    subprocess.call(
        ["git", "checkout", "."],
        stderr=subprocess.DEVNULL,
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
    parser.add_argument(
        "--proxy",
        help="use the specified proxy "
        "(e.g. socks5:host:port or http://user:password@host:port)",
    )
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
        "--budget",
        type=int,
        default=10000,
        help="maximum number of requests before stopping, to bound a "
        "malicious server that keeps advertising new files (default 10000; "
        "use 0 for no limit)",
    )
    parser.add_argument(
        "--max-response-bytes",
        type=int,
        default=1024 * 1024 * 1024,
        help="maximum size in bytes of a single response body, to "
        "bound a malicious server that streams an endless body "
        "(default 1073741824; use 0 for no limit)",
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
        parser.error(f"invalid number of jobs, got `{args.jobs}`")

    # retry
    if args.retry < 1:
        parser.error(f"invalid number of retries, got `{args.retry}`")

    # timeout
    if args.timeout < 1:
        parser.error(f"invalid timeout, got `{args.timeout}`")

    if args.max_response_bytes < 0:
        parser.error(
            f"invalid max response bytes, got `{args.max_response_bytes}`"
        )

    # header
    http_headers = {"User-Agent": args.user_agent}
    if args.header:
        for header in args.header:
            tokens = header.split("=", maxsplit=1)
            if len(tokens) != 2:
                parser.error(
                    f"http header must have the form NAME=VALUE, got `{header}`"
                )
            name, value = tokens
            http_headers[name.strip()] = value.strip()

    # proxy
    if args.proxy:
        proxy_valid = False

        # an optional `user:password@` (percent-encoded) may precede the host
        auth = r"(?:([^:@/]*)(?::([^@/]*))?@)?"
        for pattern, proxy_type in [
            (rf"^socks5:{auth}(.*):(\d+)$", socks.PROXY_TYPE_SOCKS5),
            (rf"^socks4:{auth}(.*):(\d+)$", socks.PROXY_TYPE_SOCKS4),
            (rf"^http://{auth}(.*):(\d+)$", socks.PROXY_TYPE_HTTP),
            (rf"^{auth}(.*):(\d+)$", socks.PROXY_TYPE_SOCKS5),
        ]:
            m = re.match(pattern, args.proxy)
            if m:
                username, password, host, port = m.groups()
                socks.setdefaultproxy(
                    proxy_type,
                    host,
                    int(port),
                    username=urllib.parse.unquote(username)
                    if username
                    else None,
                    password=urllib.parse.unquote(password)
                    if password
                    else None,
                )
                socket.socket = socks.socksocket
                proxy_valid = True
                break

        if not proxy_valid:
            parser.error(f"invalid proxy, got `{args.proxy}`")

    # output directory
    output_dir = Path(args.directory)
    if not output_dir.exists():
        output_dir.mkdir(parents=True)

    if not output_dir.is_dir():
        parser.error(f"`{args.directory}` is not a directory")

    # client certificate
    if args.client_cert_p12:
        cert = Path(args.client_cert_p12)
        if not cert.exists():
            parser.error(
                f"client certificate `{args.client_cert_p12}` does not exist"
            )

        if not cert.is_file():
            parser.error(
                f"client certificate `{args.client_cert_p12}` is not a file"
            )

        if args.client_cert_p12_password is None:
            parser.error("client certificate password is required")

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # fetch everything
    sys.exit(
        fetch_git(
            args.url,
            output_dir,
            args.jobs,
            args.retry,
            args.timeout,
            http_headers,
            args.branches,
            args.client_cert_p12,
            args.client_cert_p12_password,
            args.method,
            args.any_status,
            args.budget,
            args.max_response_bytes,
        )
    )


if __name__ == "__main__":
    main()
