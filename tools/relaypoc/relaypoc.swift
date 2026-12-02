import Foundation
import Network

// Minimal iCloud Private Relay client PoC using Apple's public RelayHop API.
// Sends a DNS query for example.com to 1.1.1.1:53 over UDP through the relay.

setbuf(stdout, nil)
let mode = ProcessInfo.processInfo.environment["HOPS"] ?? "chain"
var hops: [ProxyConfiguration.RelayHop] = []
let env = ProcessInfo.processInfo.environment
let fmt = Int(env["FMT"] ?? "0") ?? 0
let tok = env["TOKEN"] ?? ""
let kid = env["KID"] ?? ""
var extra: [String: String] = [:]
switch fmt {
case 0: extra = [:]
case 1: extra = ["proxy-authorization": "PrivateToken token=\"\(tok)\", key-id=\"\(kid)\""]
case 2: extra = ["proxy-authorization": "Preshared \(tok)"]
case 3: extra = ["proxy-authorization": tok]
case 4: extra = ["proxy-authorization": "PrivateToken token=\"\(tok)\""]
default: extra = [:]
}
func hop(_ u: String) -> ProxyConfiguration.RelayHop {
    ProxyConfiguration.RelayHop(http3RelayEndpoint: .url(URL(string: u)!), additionalHTTPHeaderFields: extra)
}
switch mode {
case "ingress": hops = [hop("https://mask.icloud.com:443")]
case "egress": hops = [hop("https://apple-relay.fastly-edge.com:443")]
case "cp4": hops = [hop("https://cp4.cloudflare.com:443")]
case "chain": hops = [hop("https://mask.icloud.com:443"), hop("https://apple-relay.fastly-edge.com:443")]
case "chainCF": hops = [hop("https://mask.icloud.com:443"), hop("https://apple-relay.cloudflare.com:443")]
default: hops = [hop("https://mask.icloud.com:443")]
}
let proxyConfig = ProxyConfiguration(relayHops: hops)
print("hops mode:", mode)

let params = NWParameters()
params.allowLocalEndpointReuse = true
let privacyContext = NWParameters.PrivacyContext(description: "relaypoc")
privacyContext.proxyConfigurations = [proxyConfig]
params.setPrivacyContext(privacyContext)

let useTCP = (ProcessInfo.processInfo.environment["TCP"] ?? "0") == "1"
let conn: NWConnection
if useTCP {
    conn = NWConnection(host: "example.com", port: 80, using: params)
} else {
    conn = NWConnection(host: "1.1.1.1", port: 53, using: params)
}

// DNS query: example.com A
let dns: [UInt8] = [
    0x12,0x34, 0x01,0x00, 0x00,0x01, 0x00,0x00, 0x00,0x00, 0x00,0x00,
    7,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65, 3,0x63,0x6f,0x6d, 0x00,
    0x00,0x01, 0x00,0x01
]
let data = Data(dns)

let queue = DispatchQueue(label: "relaypoc")
conn.stateUpdateHandler = { state in
    print("state: \(state)")
    if case .ready = state {
        print("READY — sending DNS query")
        conn.send(content: data, completion: .contentProcessed { err in
            print("sent: \(err.map(String.init(describing:)) ?? "ok")")
        })
    }
    if case .failed(let e) = state { print("FAILED: \(e)"); exit(2) }
}
if useTCP {
    conn.send(content: Data("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".utf8), completion: .contentProcessed { e in print("tcp sent: \(e.map(String.init(describing:)) ?? "ok")") })
}
conn.receiveMessage { data, _, _, err in
    if let d = data {
        print("GOT \(d.count) bytes: \(d.map { String(format: "%02x", $0) }.joined().prefix(120))")
        if d.count > 3, d[3] & 0x80 != 0 { print("DNS QR=1 — relayed reply!") }
    } else { print("receive err: \(err.map(String.init(describing:)) ?? "-")") }
    exit(0)
}
conn.start(queue: queue)
print("started; waiting...")
dispatchMain()
