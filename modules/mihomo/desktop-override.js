// Auto-generated from source/security-source.yaml. DO NOT EDIT DIRECTLY.
// 适用于 Clash Verge Rev / Mihomo Party (Clash Party) 全局扩展脚本（Global Extend Script）
// 功能：注入零泄露弱网 DNS + TUN 防 SMHNR 泄露 + 局域网零拷贝排除 + 高吞吐进程直连前置

function main(config) {
  config.ipv6 = false;
  config["tcp-concurrent"] = true;
  config["keep-alive-idle"] = 15;
  config["keep-alive-interval"] = 15;

  config.dns = {
    "enable": true,
    "cache-algorithm": "arc",
    "prefer-h3": false,
    "ipv6": false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "respect-rules": true,
    "default-nameserver": [
      "223.5.5.5",
      "119.29.29.29"
    ],
    "proxy-server-nameserver": [
      "https://223.5.5.5/dns-query",
      "https://1.12.12.12/dns-query",
      "tls://223.5.5.5"
    ],
    "direct-nameserver": [
      "https://223.5.5.5/dns-query",
      "https://1.12.12.12/dns-query",
      "tls://223.5.5.5"
    ],
    "direct-nameserver-follow-policy": true,
    "nameserver": [
      "https://1.1.1.1/dns-query",
      "https://8.8.8.8/dns-query",
      "tls://1.1.1.1"
    ],
    "nameserver-policy": {
      "captive.apple.com": "system",
      "connectivitycheck.gstatic.com": "system",
      "+.cmpassport.com": "system",
      "+.id6.me": "system",
      "+.wostore.cn": "system",
      "+.lan": "system",
      "+.local": "system",
      "+.internal": "system",
      "+.home.arpa": "system",
      "geosite:cn,apple-cn,microsoft@cn,steam@cn": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.cn": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "stun.qq.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "stun.weixin.qq.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "localhost.ptlogin2.qq.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.msftconnecttest.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.msftncsi.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "time.*.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "time.*.gov": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "time.*.apple.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "ntp.*.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.ntp.org.cn": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "pool.ntp.org": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.ccb.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.abcchina.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.cmbchina.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.95516.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.bankcomm.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.psbc.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.pingan.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.citicbank.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.deepseek.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.doubao.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.kimi.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.tongyi.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.qianwen.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.minimax.chat": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.hailuoai.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.alipan.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.aliyundrive.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.123pan.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.115.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.115cdn.net": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.baidupcs.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.xiaohongshu.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.xhscdn.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.weibo.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.zhihu.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.meituan.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.dianping.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.amap.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.didiglobal.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.xiaojukeji.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.douyin.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.douyincdn.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.douyinpic.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.douyinstatic.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.douyinvod.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.douyinec.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.jinritemai.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.ecombdapi.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.ecombdimg.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.ecombdstatic.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.zijieapi.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.snssdk.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.amemv.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.pstatp.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.byteimg.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.bytegecko.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.bytegoofy.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.bytedance.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.qishui.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ],
      "+.ndcpp.com": [
        "https://223.5.5.5/dns-query",
        "https://1.12.12.12/dns-query",
        "tls://223.5.5.5"
      ]
    },
    "fake-ip-filter": [
      "*.lan",
      "*.local",
      "*.internal",
      "*.home.arpa",
      "*.ccb.com",
      "*.abcchina.com",
      "*.abcchina.com.cn",
      "*.icbc.com.cn",
      "*.cmbchina.com",
      "*.boc.cn",
      "*.95516.com",
      "*.bankcomm.com",
      "*.psbc.com",
      "*.pingan.com",
      "*.citicbank.com",
      "*.cib.com.cn",
      "*.spdb.com.cn",
      "*.12306.cn",
      "*.gov.cn",
      "*.cmpassport.com",
      "*.id6.me",
      "*.wostore.cn",
      "captive.apple.com",
      "connectivitycheck.gstatic.com",
      "localhost.ptlogin2.qq.com",
      "*.msftconnecttest.com",
      "*.msftncsi.com",
      "time.*.com",
      "time.*.gov",
      "time.*.apple.com",
      "ntp.*.com",
      "*.ntp.org.cn",
      "pool.ntp.org",
      "stun.qq.com",
      "stun.weixin.qq.com"
    ]
  };

  config.tun = Object.assign({}, config.tun || {}, {
    enable: true,
    stack: "mixed",
    "auto-route": true,
    "auto-detect-interface": true,
    "strict-route": true,
    "dns-hijack": ["any:53", "tcp://any:53"],
    "route-exclude-address": [
      "10.0.0.0/8",
      "100.64.0.0/10",
      "127.0.0.0/8",
      "169.254.0.0/16",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "224.0.0.0/4",
      "255.255.255.255/32"
    ],
  });

  const bypassRules = [
    "PROCESS-NAME,obs64.exe,DIRECT",
    "PROCESS-NAME,OBS,DIRECT",
    "PROCESS-NAME,直播伴侣.exe,DIRECT",
    "PROCESS-NAME,localsend_app.exe,DIRECT",
    "PROCESS-NAME,LocalSend,DIRECT",
    "PROCESS-NAME,BaiduNetdisk.exe,DIRECT",
    "PROCESS-NAME,aDrive.exe,DIRECT",
    "PROCESS-NAME,QuarkCloudDrive.exe,DIRECT",
    "PROCESS-NAME,Thunder.exe,DIRECT",
    "PROCESS-NAME,qbittorrent.exe,DIRECT",
    "PROCESS-NAME,aria2c.exe,DIRECT",
    "PROCESS-NAME,aria2c,DIRECT"
  ];
  const existing = Array.isArray(config.rules) ? config.rules : [];
  const existingSet = new Set(existing);
  const toPrepend = bypassRules.filter((r) => !existingSet.has(r));
  config.rules = [...toPrepend, ...existing];

  return config;
}
