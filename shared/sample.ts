export const SAMPLE_LOG = `dec/23 08:01:12 system,info,account user admin logged in from 192.168.88.2 via winbox
dec/23 08:02:40 pppoe,ppp,info pppoe-out1: <budi_warung> logged in, 10.10.0.14
dec/23 08:04:03 pppoe,ppp,info pppoe-out1: <sari_net> logged in, 10.10.0.22
dec/23 08:11:27 pppoe,ppp,info pppoe-out1: <andi_home> logged in, 10.10.0.31
dec/23 08:15:44 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 45.13.201.77:51422->203.0.113.10:8291, len 60
dec/23 08:15:45 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 45.13.201.77:51423->203.0.113.10:22, len 60
dec/23 08:15:46 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 45.13.201.77:51424->203.0.113.10:23, len 60
dec/23 08:20:05 pppoe,ppp,error pppoe-out1: <sari_net>: authentication failed: user not found
dec/23 08:20:19 system,error,critical login failure for user admin from 45.13.201.77 via winbox
dec/23 08:20:26 system,error,critical login failure for user admin from 45.13.201.77 via ssh
dec/23 08:20:39 system,error,critical login failure for user support from 45.13.201.77 via ssh
dec/23 08:21:02 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 45.13.201.77:51501->203.0.113.10:8291, len 60
dec/23 08:34:51 pppoe,ppp,error pppoe-out1: user <andi_home> authentication failed - Radius timeout
dec/23 08:41:10 pppoe,ppp,info pppoe-out1: <andi_home> logged in, 10.10.0.31
dec/23 08:42:33 pppoe,ppp,info pppoe-out1: <sari_net> logged in, 10.10.0.22
dec/23 08:55:17 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 185.220.101.4:41022->203.0.113.10:22, len 60
dec/23 08:55:19 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 185.220.101.4:41023->203.0.113.10:22, len 60
dec/23 08:55:21 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 185.220.101.4:41024->203.0.113.10:8291, len 60
dec/23 08:56:04 system,error,critical login failure for user admin from 185.220.101.4 via ssh
dec/23 08:56:31 system,error,critical login failure for user admin from 185.220.101.4 via ssh
dec/23 09:02:48 pppoe,ppp,error pppoe-out1: <sari_net>: authentication failed: user not found
dec/23 09:03:22 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 45.13.201.77:51610->203.0.113.10:8291, len 60
dec/23 09:04:10 pppoe,ppp,info pppoe-out1: <budi_warung> logged out, 0 0 0 0 0 0
dec/23 09:07:55 pppoe,ppp,error pppoe-out1: user <budi_warung> authentication failed - Radius timeout
dec/23 09:09:02 firewall,info input: in:ether1 out:(none), src-mac 9c:1a:22:10:4b:01, proto TCP (SYN), 103.94.16.20:44322->203.0.113.10:8080, len 60
extracted from router01 — page 1`
