import socket
import struct
import time
import select
import sys

ICMP_ECHO_REQUEST = 8

def checksum(source_string):
    sum = 0
    count_to = (len(source_string) // 2) * 2
    count = 0
    while count < count_to:
        this_val = source_string[count + 1] * 256 + source_string[count]
        sum += this_val
        sum &= 0xffffffff
        count += 2
    if count_to < len(source_string):
        sum += source_string[len(source_string) - 1]
        sum &= 0xffffffff
    sum = (sum >> 16) + (sum & 0xffff)
    sum += (sum >> 16)
    answer = ~sum
    answer &= 0xffff
    answer = answer >> 8 | (answer << 8 & 0xff00)
    return answer

def create_packet(id, seq):
    header = struct.pack('bbHHh', ICMP_ECHO_REQUEST, 0, 0, id, seq)
    data = struct.pack('d', time.time())
    my_checksum = checksum(header + data)
    header = struct.pack('bbHHh', ICMP_ECHO_REQUEST, 0,
                         socket.htons(my_checksum), id, seq)
    return header + data

def ping_once(dest_addr, timeout=1):
    try:
        dest_ip = socket.gethostbyname(dest_addr)
    except socket.gaierror:
        print(f"Cannot resolve {dest_addr}")
        return None

    icmp = socket.getprotobyname("icmp")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, icmp)
    except PermissionError:
        print("Run as root/administrator (raw sockets require privilege).")
        sys.exit(1)

    packet_id = id(sock) & 0xFFFF
    packet = create_packet(packet_id, 1)
    sock.sendto(packet, (dest_ip, 1))
    send_time = time.time()

    ready = select.select([sock], [], [], timeout)
    if not ready[0]:
        sock.close()
        return None

    recv_packet, addr = sock.recvfrom(1024)
    recv_time = time.time()
    sock.close()

    icmp_header = recv_packet[20:28]
    icmp_type, code, chk, p_id, seq = struct.unpack('bbHHh', icmp_header)

    if icmp_type == 0 and p_id == packet_id:
        return (recv_time - send_time) * 1000
    return None

def ping(host, count=4):
    print(f"Pinging {host}:")
    for i in range(count):
        rtt = ping_once(host)
        if rtt is not None:
            print(f"  Reply from {host}: time={rtt:.2f}ms")
        else:
            print(f"  Request timeout for seq {i+1}")
        time.sleep(1)

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    ping(target)
