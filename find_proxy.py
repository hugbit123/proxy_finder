# -*- coding: utf-8 -*-
"""
免费代理按省份筛选工具
流程：从 GitHub 公开代理列表抓取 -> ip2region 离线库筛省份 -> 实际连通性测试并核对出口 IP 归属地
用法：python find_proxy.py 天津
"""
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

# 目标省份关键字（默认天津）
TARGET = sys.argv[1] if len(sys.argv) > 1 else "天津"
XDB_PATH = "ip2region.xdb"
TIMEOUT = 8  # 单个代理 HTTPS 请求总超时（秒）
CONNECT_TIMEOUT = 4  # TCP 连接超时（秒），死端口快速跳过

# GitHub 上定时更新的免费代理列表：(协议, 地址)
SOURCES = [
    ("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("socks4", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt"),
    ("socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("socks4", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt"),
    ("socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt"),
    ("socks4", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt"),
    ("socks5", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt"),
    ("http", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt"),
    ("socks4", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4_RAW.txt"),
    ("socks5", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt"),
    ("http", "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt"),
    ("socks5", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"),
    ("http", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt"),
    ("socks4", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks4.txt"),
    ("socks5", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt"),
    ("socks4", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks4.txt"),
    ("socks5", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt"),
    ("socks4", "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks4.txt"),
    ("socks5", "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt"),
]

IP_PORT_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})")


class Ip2Region:
    """ip2region xdb 格式的最小实现：整库读入内存后二分查找"""

    def __init__(self, path):
        with open(path, "rb") as f:
            self.buf = f.read()

    def search(self, ip):
        ipn = struct.unpack("!I", socket.inet_aton(ip))[0]
        # 向量索引：按 IP 前两段定位（256*256 个格子，每格 8 字节，头部 256 字节）
        il0, il1 = (ipn >> 24) & 0xFF, (ipn >> 16) & 0xFF
        idx = 256 + (il0 * 256 + il1) * 8
        s_ptr, e_ptr = struct.unpack_from("<II", self.buf, idx)
        lo, hi = 0, (e_ptr - s_ptr) // 14
        # 段索引二分查找：每段 14 字节（起始IP、结束IP、数据长度、数据指针）
        while lo <= hi:
            mid = (lo + hi) >> 1
            p = s_ptr + mid * 14
            sip, eip = struct.unpack_from("<II", self.buf, p)
            if ipn < sip:
                hi = mid - 1
            elif ipn > eip:
                lo = mid + 1
            else:
                dlen, dptr = struct.unpack_from("<HI", self.buf, p + 8)
                return self.buf[dptr:dptr + dlen].decode("utf-8", "ignore")
        return ""


def fetch_sources():
    """下载所有代理列表，返回 {(协议, ip, 端口)} 集合"""
    result = set()

    def get(src):
        proto, url = src
        try:
            data = urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "ignore")
            return proto, IP_PORT_RE.findall(data)
        except Exception:
            return proto, []

    with ThreadPoolExecutor(16) as ex:
        for proto, items in ex.map(get, SOURCES):
            for ip, port in items:
                result.add((proto, ip, int(port)))
    return result


def to_curl_proxy(proto, ip, port):
    """构造 curl 可识别的代理地址（socks 使用远程 DNS 解析）"""
    if proto == "socks5":
        return f"socks5h://{ip}:{port}"
    if proto == "socks4":
        return f"socks4a://{ip}:{port}"
    return f"http://{ip}:{port}"


def test_https_proxy(proto, ip, port):
    """通过代理直接请求 HTTPS 的 IP 查询站，返回 (出口IP, 网页文本, 耗时秒) 或 None"""
    px = to_curl_proxy(proto, ip, port)
    t0 = time.time()
    try:
        # 使用 curl 发起 HTTPS 请求，兼容 HTTP CONNECT、SOCKS4a 和 SOCKS5h
        r = subprocess.run(
            [
                "curl.exe", "-s",
                "--connect-timeout", str(CONNECT_TIMEOUT),
                "-m", str(TIMEOUT),
                "-x", px,
                "https://myip.ipip.net",
            ],
            capture_output=True,
        )
        if r.returncode != 0:
            return None
        body = r.stdout.decode("utf-8", "ignore").strip()
        # 解析 IPv4 出口地址（若返回 IPv6 则保留文本供后续比对）
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", body)
        exit_ip = m.group(1) if m else ""
        if not exit_ip and "IP" not in body:
            return None
        return exit_ip, body, round(time.time() - t0, 2)
    except Exception:
        return None


def test_douyin_https(proto, ip, port):
    """验证代理能否实际建立到抖音官网的 HTTPS 连接，返回 HTTP 状态码"""
    px = to_curl_proxy(proto, ip, port)
    try:
        r = subprocess.run(
            [
                "curl.exe", "-s",
                "--connect-timeout", "5",
                "-m", "10",
                "-o", os.devnull,
                "-w", "%{http_code}",
                "-x", px,
                "https://www.douyin.com",
            ],
            capture_output=True,
        )
        return r.stdout.decode("utf-8", "ignore").strip()
    except Exception:
        return "000"


def main():
    db = Ip2Region(XDB_PATH)
    print("[1/3] 正在从 GitHub 抓取免费代理列表...", flush=True)
    proxies = fetch_sources()
    print(f"      共获取 {len(proxies)} 条（去重后）", flush=True)

    print(f"[2/3] 用 ip2region 筛选归属地含“{TARGET}”的代理...", flush=True)
    cands = []
    for proto, ip, port in proxies:
        region = db.search(ip)
        if TARGET in region:
            cands.append((proto, ip, port, region))
    print(f"      找到 {len(cands)} 条候选", flush=True)

    print(f"[3/3] 直接对全部 {len(cands)} 条候选做 HTTPS 实测（含抖音连通性）...", flush=True)
    ok = []
    done = 0
    # 并发 80 线程调用 curl 测试，加快大批量候选扫描速度
    with ThreadPoolExecutor(80) as ex:
        futs = {ex.submit(test_https_proxy, p, i, pt): (p, i, pt, r) for p, i, pt, r in cands}
        for f in as_completed(futs):
            done += 1
            if done % 200 == 0 or done == len(cands):
                print(f"      进度：{done}/{len(cands)}", flush=True)
            p, i, pt, r = futs[f]
            res = f.result()
            if res:
                exit_ip, body, cost = res
                exit_region = db.search(exit_ip) if exit_ip else body
                in_target = (TARGET in exit_region) or (TARGET in body)
                flag = "✔" if in_target else "✘(出口不在目标省)"
                dy_code = test_douyin_https(p, i, pt) if in_target else "-"
                print(
                    f"   可用 {p}://{i}:{pt}  出口={exit_ip or 'IPv6'} [{exit_region}] "
                    f"耗时{cost}s 抖音HTTP={dy_code} {flag}",
                    flush=True,
                )
                if in_target:
                    ok.append((cost, p, i, pt, exit_region, dy_code))

    ok.sort()
    out_file = f"https_{TARGET}.txt"
    with open(out_file, "w", encoding="utf-8") as f:
        for cost, p, i, pt, reg, dy_code in ok:
            f.write(f"{p}://{i}:{pt}\t{reg}\t{cost}s\tdouyin={dy_code}\n")
    print(f"\n完成：{len(ok)} 个支持 HTTPS 的{TARGET}代理，已保存到 {out_file}", flush=True)


if __name__ == "__main__":
    main()
