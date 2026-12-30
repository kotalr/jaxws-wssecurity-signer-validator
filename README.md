# JAX-WS WS-Security Signer & Validator (EET 2.0)

A lightweight, stateless **JAX-WS** library for **signing outbound** and **validating inbound** SOAP messages under **OASIS WS-Security 1.0 (X.509)**.

Built primarily for Czech e-government interfaces—such as **EET 2.0**, **SÚKL**, and **ČSSZ**—it works as a plug-and-play `SOAPHandler` pair or as standalone utilities.

> **Production-proven:** Deployed in the **[KasaQ.cz](https://kasaq.cz)** POS platform for EET 2.0 reporting.

---

## Key Features

### Outbound Signing (`WSSecuritySignatureHandler`)
* **WS-Security 1.0:** Signs `<soap:Body>` and optional `<wsu:Timestamp>` via `Exclusive C14N`.
* **Algorithms & Keystores:** Loads `.p12` credentials directly and supports `RSA-SHA256` or `RSA-SHA1`.
* **Safe & Clean:** Prevents duplicate headers in pooled clients, strips XML line breaks (`&#xd;`), and captures `X-Global-Transaction-Id` headers.

### Inbound Validation (`WSSecuritySignatureValidator`)
* **XML-DSig & Security:** Verifies `<ds:Signature>` integrity with strict secure validation enabled.
* **Timestamp & Trust Checks:** Validates `<wsu:Timestamp>` expiration (with configurable clock skew) and checks X.509 certificates against an optional `KeyStore` (TrustStore).
* **Flexible Deployment:** Runs automatically in a JAX-WS handler chain or manually via `validate(SOAPMessage)`.

---

## Requirements

* **Java 17+**
* **Jakarta XML Web Services** (`jakarta.xml.ws-api`, Metro, or Apache CXF)
---

## Usage Examples: Outbound Signing

### 1. Basic Signing for EET 2.0

The default constructor uses `RSA-SHA256` without a `<wsu:Timestamp>`, matching EET 2.0 requirements.

```java
byte[] cert = Files.readAllBytes(Path.of("cert.p12"));
var signer = new WSSecuritySignatureHandler(cert, "secret");

BindingProvider bp = (BindingProvider) port;
bp.getBinding().setHandlerChain(List.of(signer));
```

To read or clean up the correlation ID from HTTP response headers:

```java
String txId = WSSecuritySignatureHandler.getLastGlobalTransactionId();
WSSecuritySignatureHandler.clearLastGlobalTransactionId();
```

### 2. Signing with Timestamp (SÚKL, ČSSZ)

Pass `true` as the fourth argument to include a 5-minute `<wsu:Timestamp>`:

```java
var handler = new WSSecuritySignatureHandler(cert, "secret", true, true);
```
---

## Usage Examples: Inbound Validation

### 3. Automatic Validation in JAX-WS Handler Chain

Combine the signer and validator in the same handler chain to automatically sign outgoing requests and verify incoming server responses:

```java
// Load your TrustStore (.p12 or .jks) containing trusted CA certificates
KeyStore trustStore = KeyStore.getInstance("PKCS12");
try (InputStream is = Files.newInputStream(Path.of("truststore.p12"))) {
    trustStore.load(is, "truststorePassword".toCharArray());
}

// Register both handlers (validates certificate expiry and trust chain)
List<Handler> chain = new ArrayList<>();
chain.add(new WSSecuritySignatureHandler(cert, "secret"));
chain.add(new WSSecuritySignatureValidator(trustStore, true));

((BindingProvider) port).getBinding().setHandlerChain(chain);
```

### 4. Standalone Validation of a `SOAPMessage`

You can also validate a raw SOAP message manually (e.g., on the server side or in unit tests):

```java
// Default constructor: checks signature & certificate validity (no TrustStore, signature optional)
WSSecuritySignatureValidator validator = new WSSecuritySignatureValidator();
X509Certificate signerCert = validator.validate(soapMessage);

if (signerCert != null) {
    System.out.println("Valid signature from: " + signerCert.getSubjectX500Principal());
}
```

### 5. Configuration Options for `WSSecuritySignatureValidator`

The full constructor lets you fine-tune validation behavior:

```java
WSSecuritySignatureValidator validator = new WSSecuritySignatureValidator(
        trustStore,              // KeyStore for PKIX chain validation (or null to skip)
        true,                    // Check X.509 certificate expiration
        Duration.ofSeconds(60),  // Allowed clock skew for <wsu:Timestamp>
        true                     // Require signature (throws SecurityException if missing)
);
```
