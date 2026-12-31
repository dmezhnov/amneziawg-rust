//! Our daemon against the original one, each in a network namespace of its own
//! with a cable between them. Started by `mise run interop`.

use crate::common::{
    DAEMON, Namespace, enter, has_link, new_keys, run, socket, transfer, wait_for, write,
};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub const ON_THE_SERVER: &str = "v3.1.20260814";
pub const LATEST: &str = "v3.1.20261221";
const SIZE: usize = 20 << 20;

/// As on the server, except for the keys.
pub const SERVER: &str = "S1 = 77\nS2 = 33\nS3 = 45\nS4 = 12\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\
    ContentPaddingAddition = 10-100\nRekeyAfterTime = 100-120\nRekeyTimeout = 3-7\n\
    RejectAfterTime = 150-180\nKeepaliveTimeout = 5-15\nMaxHandshakeAttempts = 15-20\n\
    RandomTrailers = on\nDisableCookies = on\n";
/// Only a client sends these.
pub const CLIENT: &str = "Jc = 5\nJmin = 40\nJmax = 90\nI1 = <b 0xc0ffee><r 40><t><rc 9><rd 4>\n";
/// Sessions of seconds, and ranges of headers.
const FAST: &str = "S1 = 15\nS2 = 18\nS3 = 20\nS4 = 25\nH1 = 123456-123500\nH2 = 67543-67550\n\
    H3 = 123123-123200\nH4 = 32345-32350\nRekeyAfterTime = 2-3\nRekeyTimeout = 1-2\n\
    RejectAfterTime = 8-9\nKeepaliveTimeout = 1-2\nRandomTrailers = on\n";
const PLAIN: &str = "";

/// Versions of the original, `None` is our daemon.
struct Pair {
    client: Option<&'static str>,
    server: Option<&'static str>,
}

struct Side {
    namespace: Namespace,
    name: &'static str,
    /// Addresses on the cable and in the tunnel.
    outside: &'static str,
    inside: &'static str,
    keys: (String, String),
}

impl Side {
    #[track_caller]
    fn run(&self, program: &'static str, arguments: &[&str]) -> String {
        let arguments: Vec<String> = arguments.iter().map(|a| (*a).to_owned()).collect();
        self.namespace.call(move || {
            let arguments: Vec<&str> = arguments.iter().map(|a| &a[..]).collect();
            run(program, &arguments)
        })
    }

    #[track_caller]
    fn configure(&self, parameters: &str, header_key: &str, other: &Self, more: &str) {
        let header_key = match header_key {
            "" => String::new(),
            key => format!("HeaderProtectionKey = {key}\n"),
        };
        let text = format!(
            "[Interface]\nPrivateKey = {}\nListenPort = 7000\n{header_key}{parameters}\
             [Peer]\nPublicKey = {}\nAllowedIPs = {}/32\n{more}",
            self.keys.0, other.keys.1, other.inside,
        );
        run("awg", &["setconf", self.name, &write(self.name, &text)]);
    }

    #[track_caller]
    fn ping(&self, other: &Self, count: &str) -> String {
        self.run("ping", &["-c", count, "-i", "0.02", "-W", "8", other.inside])
    }

    fn latest_handshake(&self) -> u64 {
        let text = run("awg", &["show", self.name, "latest-handshakes"]);
        text.split_whitespace().last().unwrap().parse().unwrap()
    }

    fn endpoint(&self) -> String {
        let text = run("awg", &["show", self.name, "endpoints"]);
        text.split_whitespace().last().unwrap().to_owned()
    }
}

#[track_caller]
fn assert_nothing_lost(ping: &str) {
    assert!(ping.contains(" 0% packet loss"), "{ping}");
}

impl Pair {
    /// Client and server with a cable, daemons and addresses, not configured.
    fn start(&self) -> [Side; 2] {
        let directory =
            std::env::var("AWG_GO_DIRECTORY").expect("run this test with `mise run interop`");
        let programs = [self.client, self.server].map(|version| match version {
            Some(version) => &*format!("{directory}/{version}").leak(),
            None => DAEMON,
        });
        let names = [("client", "192.168.7.1", "10.7.0.1"), ("server", "192.168.7.2", "10.7.0.2")];
        let sides = names.map(|(name, outside, inside)| Side {
            namespace: Namespace::new(),
            name,
            outside,
            inside,
            keys: new_keys(),
        });
        let threads = [&sides[0], &sides[1]].map(|side| {
            side.namespace.call(|| {
                // SAFETY: no pointers.
                unsafe { libc::syscall(libc::SYS_gettid) }.to_string()
            })
        });
        let [a, b] = &threads;
        run(
            "ip",
            &["link", "add", "cable", "netns", a, "type", "veth", "peer", "cable", "netns", b],
        );
        for (side, program) in sides.iter().zip(programs) {
            let Side { name, outside, inside, .. } = side;
            side.run("ip", &["address", "add", &format!("{outside}/24"), "dev", "cable"]);
            side.run("ip", &["link", "set", "cable", "up"]);
            // With LOG_LEVEL the daemon keeps our output, so it must not be a pipe.
            let name = *name;
            let status =
                side.namespace.call(move || Command::new(program).arg(name).status().unwrap());
            assert!(status.success(), "{program}: {status}");
            wait_for("the socket", || Path::new(&socket(name)).exists());
            side.run("ip", &["address", "add", &format!("{inside}/24"), "dev", name]);
            side.run("ip", &["link", "set", name, "mtu", "1376", "up"]);
        }
        sides
    }

    /// The version on the server loses the first packet after a new configuration,
    /// also when it talks to itself.
    fn warm_up(&self, client: &Side, server: &Side) {
        if [self.client, self.server].contains(&Some(ON_THE_SERVER)) {
            client.ping(server, "3");
        }
    }

    fn check_all(&self) {
        let [client, server] = &self.start();
        let key = &run("awg", &["genkey"]).trim().to_owned();
        let other_key = &run("awg", &["genkey"]).trim().to_owned();
        let endpoint = &format!("Endpoint = {}:7000\n", server.outside);
        let [as_client, as_server] = [&format!("{CLIENT}{SERVER}"), SERVER];

        // With another header key nothing may get through, or this proves nothing.
        server.configure(as_server, key, client, "");
        client.configure(as_client, other_key, server, endpoint);
        let address = server.inside;
        client.run("sh", &["-c", &format!("! ping -c 20 -i 0.1 -W 1 {address}")]);
        assert_eq!((client.latest_handshake(), server.latest_handshake()), (0, 0));

        client.configure(as_client, key, server, endpoint);
        self.warm_up(client, server);
        assert_nothing_lost(&client.ping(server, "5"));
        assert_nothing_lost(&server.ping(client, "5"));
        assert!(client.latest_handshake() > 0 && server.latest_handshake() > 0);
        transfer(&client.namespace, &server.namespace, server.inside, SIZE);
        transfer(&server.namespace, &client.namespace, client.inside, SIZE);

        // The client gets another address, then another port.
        let address = |action, ip: &str| {
            client.run("ip", &["address", action, &format!("{ip}/24"), "dev", "cable"])
        };
        // Else the second address goes together with the first one; systems differ.
        let keep = "echo 1 > /proc/sys/net/ipv4/conf/cable/promote_secondaries";
        client.run("sh", &["-c", keep]);
        address("add", "192.168.7.9");
        address("delete", client.outside);
        assert_nothing_lost(&client.ping(server, "20"));
        assert_eq!(server.endpoint(), "192.168.7.9:7000");
        assert_nothing_lost(&server.ping(client, "5"));
        run("awg", &["set", client.name, "listen-port", "7001"]);
        assert_nothing_lost(&client.ping(server, "20"));
        assert_eq!(server.endpoint(), "192.168.7.9:7001");
        assert_nothing_lost(&server.ping(client, "5"));
        // So does the server; its packets tell the client.
        run("awg", &["set", server.name, "listen-port", "7002"]);
        assert_nothing_lost(&server.ping(client, "20"));
        assert_eq!(client.endpoint(), format!("{}:7002", server.outside));

        // Short sessions: several are used up while packets go both ways.
        run("awg", &["set", server.name, "listen-port", "7000"]);
        for (parameters, key) in [(FAST, &key[..]), (PLAIN, "")] {
            server.configure(parameters, key, client, "");
            client.configure(parameters, key, server, endpoint);
            self.warm_up(client, server);
            assert_nothing_lost(&client.ping(server, "5"));
            if parameters == FAST {
                let first = client.latest_handshake();
                assert_nothing_lost(&client.ping(server, "400"));
                assert!(client.latest_handshake() >= first + 4, "the session is still the old one");
                std::thread::sleep(Duration::from_secs(10));
                assert_nothing_lost(&server.ping(client, "5"));
            }
            transfer(&client.namespace, &server.namespace, server.inside, SIZE);
            transfer(&server.namespace, &client.namespace, client.inside, SIZE);
        }
        for side in [client, server] {
            side.run("ip", &["link", "delete", side.name]);
            wait_for("the daemon ends", || !Path::new(&socket(side.name)).exists());
        }
        assert!(!has_link("client"));
    }
}

macro_rules! pairs {
    ($($name:ident: $client:expr, $server:expr;)*) => {$(
        #[test]
        #[ignore = "needs the original: mise run interop"]
        fn $name() {
            if enter(concat!("interop::", stringify!($name))) {
                Pair { client: $client, server: $server }.check_all();
            }
        }
    )*};
}

pairs! {
    client_of_the_server_version: None, Some(ON_THE_SERVER);
    server_of_the_server_version: Some(ON_THE_SERVER), None;
    client_of_the_latest_version: None, Some(LATEST);
    server_of_the_latest_version: Some(LATEST), None;
    // The controls.
    ours_alone: None, None;
    original_alone: Some(LATEST), Some(LATEST);
    original_of_the_server_alone: Some(ON_THE_SERVER), Some(ON_THE_SERVER);
}
