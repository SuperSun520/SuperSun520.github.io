import bz2
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import hashlib
import io
import os
import re
import subprocess
import tarfile
from urllib.parse import urljoin
import requests

# ==========================================
# 1. 上游源列表（按优先级从高到低排列，越靠前优先级越高）
# 格式为 "文件夹名称": "源地址"
# ==========================================
UPSTREAM_REPOS = {
    # --- 第一梯队：作者官方源 / 精品独立源（优先级最高） ---
    "电话助手源": "https://apt.htv123.com/",
    "老牌猫源": "https://apt.25mao.com/",
    "px86源": "https://repo.px86.dev/",
    "Hello真皮源": "https://rootless.002599.xyz/",
    "iosdump源": "https://iosdumpzzz.github.io/iosdump.repo/",
    "来了老弟源": "https://laileld.github.io/repo/",
    "乌贼力量源": "https://lclrc.github.io/repo/",
    "赵楠源": "https://invalidunit.github.io/repo/",
    "刀刀源": "https://xiangfeidexiaohuo.github.io/",
    #"lenglengyu源": "https://lenglengyu.com/",
    "季伯之家源": "https://sini921.github.io", 
    #"CyPwn源": "https://repo.cypwn.xyz/",
    "搬运工源": "https://byg.iosios.net/",
}

# ==========================================
# 2. 核心参数配置
# ==========================================
MIRROR_DIR = "."
SYNC_DEBS_DIR = os.path.join(MIRROR_DIR, "debs")
LOCAL_DEBS_DIR = os.path.join(MIRROR_DIR, "local_debs")
MAX_FILE_SIZE_MB = 95
MAX_WORKERS = 8

HEADERS = {
    "User-Agent": "Cydia/1.1.36 CFNetwork/1404.0.5 Darwin/22.3.0",
    "X-Machine": "iPhone14,2",
    "X-Unique-ID": "8843d7f92416211de9ebb963ff4ce28125932878",
    "X-Firmware": "16.5",
    "Referer": "https://byg.iosios.net/",
}


def get_hashes(filepath):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()

def extract_deb_control(deb_path):
    try:
        res = subprocess.run(
            ["dpkg-deb", "-f", deb_path],
            capture_output=True, text=True, check=True
        )
        if res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass

    try:
        with open(deb_path, "rb") as f:
            if f.read(8) != b"!<arch>\n":
                return None
            while True:
                header = f.read(60)
                if len(header) < 60:
                    break
                name = header[:16].decode("utf-8", errors="ignore").strip()
                size = int(header[48:58].decode("utf-8", errors="ignore").strip())
                data = f.read(size)
                if size % 2 == 1:
                    f.read(1)

                if name.startswith("control.tar"):
                    mode = "r:gz" if name.endswith(".gz") else ("r:xz" if name.endswith(".xz") else "r:*")
                    with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tar:
                        for member in tar.getmembers():
                            if member.name.endswith("control"):
                                extracted = tar.extractfile(member)
                                if extracted:
                                    return extracted.read().decode("utf-8", errors="ignore").strip()
    except Exception:
        pass
    return None

def scan_local_debs(local_dir):
    os.makedirs(local_dir, exist_ok=True)
    local_packages = {}
    print("\n==========================================")
    print(f"正在扫描自有归档目录: {local_dir} ...")

    for root, _, files in os.walk(local_dir):
        for file in files:
            if not file.endswith(".deb"):
                continue
            full_path = os.path.join(root, file)
            rel_path = os.path.relpath(full_path, MIRROR_DIR).replace("\\", "/")

            control_text = extract_deb_control(full_path)
            if not control_text:
                continue

            pkg_match = re.search(r"^Package:\s*(.+)$", control_text, re.M)
            ver_match = re.search(r"^Version:\s*(.+)$", control_text, re.M)
            if not (pkg_match and ver_match):
                continue

            pkg_id = pkg_match.group(1).strip()
            pkg_ver = ver_match.group(1).strip()
            local_pkg_id = f"local.{pkg_id}"  # 添加 local. 前缀，使其与上游源插件在 Sileo 中独立并存
            size, md5_val, sha1_val, sha256_val = get_hashes(full_path)

            cleaned_lines = [
                line for line in control_text.splitlines()
                if not line.startswith(("Package:", "Filename:", "Size:", "MD5sum:", "SHA1:", "SHA256:", "Section:"))
            ]
            cleaned_lines.extend([
                f"Package: {local_pkg_id}",
                "Section: 自有归档",
                f"Filename: {rel_path}",
                f"Size: {size}",
                f"MD5sum: {md5_val}",
                f"SHA1: {sha1_val}",
                f"SHA256: {sha256_val}",
            ])

            local_packages[(local_pkg_id, pkg_ver)] = "\n".join(cleaned_lines)
            print(f"  [自有归档] 已收录: {local_pkg_id} ({pkg_ver}) -> {rel_path}")


    return local_packages

def fetch_upstream_packages(repo_url):
    if not repo_url.endswith("/"):
        repo_url += "/"

    candidates = [
        "Packages.bz2", "Packages.gz", "Packages",
        "dists/stable/main/binary-iphoneos-arm/Packages.bz2",
        "dists/stable/main/binary-iphoneos-arm64/Packages.bz2",
    ]
    try:
        r_resp = requests.get(urljoin(repo_url, "Release"), headers=HEADERS, timeout=(8, 10))
        if r_resp.status_code == 200 and "Suite:" in r_resp.text:
            matches = re.findall(r'\s+([^\s]+Packages(?:\.bz2|\.gz)?)', r_resp.text)
            if matches:
                candidates = list(dict.fromkeys(matches + candidates))
    except Exception:
        pass

    for path in candidates:
        url = urljoin(repo_url, path)
        try:
            resp = requests.get(url, headers=HEADERS, timeout=(8, 15))
            if resp.status_code == 200 and not resp.content[:15].lower().startswith(b"<!doctype"):
                if path.endswith(".bz2"):
                    return bz2.decompress(resp.content).decode("utf-8", errors="ignore")
                elif path.endswith(".gz"):
                    return gzip.decompress(resp.content).decode("utf-8", errors="ignore")
                return resp.text
        except Exception:
            pass
    return None

def download_worker(task):
    pkg_id, pkg_ver, upstream_url, local_path, index_rel_path, new_block = task
    try:
        resp = requests.get(upstream_url, headers=HEADERS, stream=True, timeout=(8, 15))
        if resp.status_code == 200:
            with open(local_path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=16384):
                    f.write(chunk)
            if os.path.getsize(local_path) > MAX_FILE_SIZE_MB * 1024 * 1024:
                os.remove(local_path)
                return False, task
            return True, task
    except Exception:
        if os.path.exists(local_path):
            try:
                os.remove(local_path)
            except Exception:
                pass
    return False, task
def sync_all_repos(repo_dict):
    os.makedirs(SYNC_DEBS_DIR, exist_ok=True)
    merged_packages = scan_local_debs(LOCAL_DEBS_DIR)
    local_count = len(merged_packages)

    valid_rel_paths = set()
    total_new = 0

    for repo_name, repo_url in repo_dict.items():
        if not repo_url.endswith("/"):
            repo_url += "/"

        print("\n==========================================")
        print(f"正在同步 [{repo_name}]: {repo_url}")
        index_text = fetch_upstream_packages(repo_url)
        if not index_text:
            print(f"  [失败] 无法获取 [{repo_name}] 的索引")
            continue

        repo_sub_dir = os.path.join(SYNC_DEBS_DIR, repo_name)
        os.makedirs(repo_sub_dir, exist_ok=True)

        blocks = index_text.strip().split("\n\n")
        skipped_dup = 0
        download_tasks = []

        for block in blocks:
            pkg_match = re.search(r"^Package:\s*(.+)$", block, re.M)
            ver_match = re.search(r"^Version:\s*(.+)$", block, re.M)
            filename_match = re.search(r"^Filename:\s*(.+)$", block, re.M)
            sha256_match = re.search(r"^SHA256:\s*([a-fA-F0-9]+)$", block, re.M)
            size_match = re.search(r"^Size:\s*(\d+)$", block, re.M)

            if not (pkg_match and ver_match and filename_match):
                continue
            if size_match and int(size_match.group(1)) > MAX_FILE_SIZE_MB * 1024 * 1024:
                continue

            pkg_id = pkg_match.group(1).strip()
            pkg_ver = ver_match.group(1).strip()
            unique_key = (pkg_id, pkg_ver)

            # 仅当包名和版本号完全一致时跳过，不同版本允许共存
            if unique_key in merged_packages:
                skipped_dup += 1
                continue

            rel_path = filename_match.group(1).strip().lstrip("./")
            orig_deb_name = os.path.basename(rel_path)
            local_deb_path = os.path.join(repo_sub_dir, orig_deb_name)
            index_rel_path = f"debs/{repo_name}/{orig_deb_name}"

            upstream_deb_url = urljoin(repo_url, rel_path)
            expected_sha256 = sha256_match.group(1).lower() if sha256_match else None
            new_block = re.sub(
                r"^Filename:\s*.+$", f"Filename: {index_rel_path}", block, flags=re.M
            )
            if re.search(r"^Section:\s*.+$", new_block, re.M):
                new_block = re.sub(r"^Section:\s*.+$", f"Section: {repo_name}", new_block, flags=re.M)
            else:
                new_block += f"\nSection: {repo_name}"

            need_download = True
            if os.path.exists(local_deb_path) and os.path.getsize(local_deb_path) > 0:
                _, _, _, current_sha256 = get_hashes(local_deb_path)
                if expected_sha256 and current_sha256 == expected_sha256:
                    need_download = False
                elif not expected_sha256:
                    need_download = False

            if need_download:
                download_tasks.append((pkg_id, pkg_ver, upstream_deb_url, local_deb_path, index_rel_path, new_block))
            else:
                valid_rel_paths.add(index_rel_path)
                merged_packages[unique_key] = new_block

        # 8 线程并发下载当前源的新文件
        if download_tasks:
            print(f"  [并发下载] 发现 {len(download_tasks)} 个新插件，启动 {MAX_WORKERS} 线程拉取...")
            repo_downloaded = 0
            with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
                futures = [executor.submit(download_worker, t) for t in download_tasks]
                for future in as_completed(futures):
                    success, task = future.result()
                    if success:
                        pkg_id, pkg_ver, _, _, index_rel_path, new_block = task
                        valid_rel_paths.add(index_rel_path)
                        merged_packages[(pkg_id, pkg_ver)] = new_block
                        repo_downloaded += 1
                        total_new += 1
                        if repo_downloaded % 50 == 0:
                            print(f"    -> [{repo_name}] 已完成 {repo_downloaded}/{len(download_tasks)}")
            print(f"  [完成] [{repo_name}] 成功下载 {repo_downloaded}/{len(download_tasks)} 个")

        if skipped_dup > 0:
            print(f"  [去重] 已跳过 {skipped_dup} 个高优先级源中已存在的同版本插件")

    # 递归清理 debs/ 所有子目录中已过期的旧 deb 文件
    for root, _, files in os.walk(SYNC_DEBS_DIR):
        for file in files:
            if file.endswith(".deb"):
                full_p = os.path.join(root, file)
                rel_p = os.path.relpath(full_p, MIRROR_DIR).replace("\\", "/")
                if rel_p not in valid_rel_paths:
                    os.remove(full_p)
                    print(f"  [清理过期] {rel_p}")

    # 生成索引文件
    final_packages_text = "\n\n".join(merged_packages.values()) + "\n"
    raw_bytes = final_packages_text.encode("utf-8")

    with open(os.path.join(MIRROR_DIR, "Packages"), "wb") as f:
        f.write(raw_bytes)
    with gzip.open(os.path.join(MIRROR_DIR, "Packages.gz"), "wb") as f:
        f.write(raw_bytes)
    with bz2.open(os.path.join(MIRROR_DIR, "Packages.bz2"), "wb") as f:
        f.write(raw_bytes)

    release_path = os.path.join(MIRROR_DIR, "Release")
    if not os.path.exists(release_path):
        release_content = (
            "Origin: My Personal & Mirror Repo\n"
            "Label: Personal Mirror Repo\n"
            "Suite: stable\n"
            "Version: 1.0\n"
            "Codename: ios\n"
            "Architectures: iphoneos-arm iphoneos-arm64 iphoneos-arm64e\n"
            "Components: main\n"
            "Description: Combined personal archive and auto-synced upstream repos\n"
        )
        with open(release_path, "w", encoding="utf-8") as f:
            f.write(release_content)

    print("\n==========================================")
    print(f"全部完成！自有归档: {local_count} 个 | 上游新增: {total_new} 个 | 源内总计: {len(merged_packages)} 个插件。")

if __name__ == "__main__":
    sync_all_repos(UPSTREAM_REPOS)
