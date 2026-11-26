import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Readiness probe for Keycloak's management interface.
 *
 * <p>The official image ships neither curl nor openssl, and the management interface inherits
 * HTTPS from the main interface (Keycloak 26 has no option to keep it plain), so a plain-HTTP
 * probe cannot work. This probe is compiled into the deployment image and used by the container
 * health check.
 *
 * <p>Loopback only. The server certificate is deliberately not verified: the probe connects to
 * 127.0.0.1 while the certificate carries the public hostname, and the interface is never
 * published outside the container.
 *
 * <p>Usage: {@code java -cp /opt/keycloak/health HealthProbe <host>:<port> <path>}. It prints the
 * start of the HTTP status line; the caller checks it for a 200.
 */
public final class HealthProbe {

    private HealthProbe() {
    }

    public static void main(String[] args) throws Exception {
        String[] target = args.length > 0 ? args[0].split(":") : new String[] {"127.0.0.1", "9000"};
        String path = args.length > 1 ? args[1] : "/health/ready";
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }

            public void checkClientTrusted(X509Certificate[] chain, String auth) {
            }

            public void checkServerTrusted(X509Certificate[] chain, String auth) {
            }
        } }, null);
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            socket.connect(new InetSocketAddress(target[0], Integer.parseInt(target[1])), 2000);
            socket.setSoTimeout(2000);
            socket.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            InputStream in = socket.getInputStream();
            System.out.print(new String(in.readNBytes(12), StandardCharsets.US_ASCII));
        }
    }
}
