# JAX-WS WS-Security SOAP Signature Handler (EET 2.0)

A lightweight, stateless `SOAPHandler` for **Jakarta XML Web Services (JAX-WS)** that digitally signs outbound and validates inbound SOAP messages according to the **OASIS WS-Security 1.0 (X.509 Certificate Token Profile)** specification.

The library is designed primarily for communicating with Czech government web services—especially the new generation of electronic sales registration **EET 2.0** (launching January 1, 2027). Thanks to its flexible configuration, it can also be easily used for **SÚKL** (State Institute for Drug Control), **ČSSZ** (Czech Social Security Administration), or any other SOAP service requiring WS-Security signatures.

> **Battle-tested in production:** This handler is deployed and verified in real-world operation within the **[KasaQ.cz](https://kasaq.cz)** POS and invoicing system, where it handles sales and refund reporting for EET 2.0.

---

## Key Features

* **OASIS WS-Security 1.0 Compliant:** Signs `<soap:Body>` (and optionally `<wsu:Timestamp>`) using Exclusive XML Canonicalization (`Exclusive C14N`).
* **PKCS#12 (`.p12`) Support:** Directly loads the private key and public X.509 certificate from a `.p12` keystore.
* **Configurable Algorithms:** Supports modern **RSA-SHA256** (default for EET 2.0) as well as legacy **RSA-SHA1**.
* **Optional Timestamp:** Automatically inserts and signs a `<wsu:Timestamp>` element with a 5-minute validity window (required by services like SÚKL or ČSSZ).
* **Duplicate Signature Protection:** Prevents adding duplicate `<wsse:Security>` headers when `Dispatch` or port instances are recycled in a connection pool.
* **Clean Base64 Output:** Automatically disables line-break characters (`&#xd;`) in XML signatures, preventing common validation errors on strict servers.
* **Transaction Tracking (`X-Global-Transaction-Id`):** Automatically extracts the correlation ID from HTTP response headers (including `SOAP Fault` responses) into a `ThreadLocal` variable for easy logging and diagnostics.

### Inbound Signature Validation (`WSSecuritySignatureValidator`)

* **Full XML-DSig Verification:** Validates `<ds:Signature>` integrity and references (`<soap:Body>`, `<wsu:Timestamp>`) with Java's `secureValidation` enabled.
* **Flexible Certificate Extraction:** Automatically extracts the signer's X.509 certificate from either `<wsse:BinarySecurityToken>` (via `wsu:Id` reference) or directly from `<ds:X509Data>`.
* **Timestamp & Expiration Checks:** Verifies `<wsu:Created>` and `<wsu:Expires>` elements against the current time with a configurable clock skew tolerance (default 60 seconds).
* **Certificate & TrustStore Validation:** Checks X.509 certificate validity periods and optionally validates the PKIX certificate chain against a provided `KeyStore` (TrustStore).
* **Dual Usage Mode:** Works both automatically as a JAX-WS `SOAPHandler` for inbound responses and standalone via `validate(SOAPMessage)`.

---

## Requirements

* **Java 17+** (uses `java.time` and standard `javax.xml.crypto.dsig`)
* **Jakarta XML Web Services** (`jakarta.xml.ws-api` / Metro / Apache CXF)

---

## Usage Examples

### 1. Basic Usage for EET 2.0 (RSA-SHA256, without Timestamp)

The default constructor configures `RSA-SHA256` and disables `<wsu:Timestamp>`, matching the **EET 2.0** technical specification.

```java
import cz.b2b.ext.crypto.WSSecuritySignatureHandler;
import jakarta.xml.ws.BindingProvider;
import jakarta.xml.ws.handler.Handler;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class EetClientExample {

    public void sendReceipt() throws Exception {
        // 1. Load the PKCS#12 (.p12) certificate
        byte p12Bytes = Files.readAllBytes(Path.of("eet_certificate.p12"));
        String password = "yourSecretPassword";

        // 2. Initialize the handler (defaults: useSha256 = true, includeTimestamp = false)
        WSSecuritySignatureHandler securityHandler = new WSSecuritySignatureHandler(p12Bytes, password);

        // 3. Obtain the JAX-WS port from your generated client (wsimport)
        EetService service = new EetService();
        EetPortType port = service.getEetPort();

        // 4. Register the handler in the JAX-WS handler chain
        BindingProvider bp = (BindingProvider) port;
        List<Handler> handlerChain = new ArrayList<>(bp.getBinding().getHandlerChain());
        handlerChain.add(securityHandler);
        bp.getBinding().setHandlerChain(handlerChain);

        // 5. Call the web service and retrieve the transaction ID from the response
        try {
            OdpovedType response = port.odeslaniTrzby(createRequest());
            
            // Retrieve X-Global-Transaction-Id from HTTP response headers for logging
            String transactionId = WSSecuritySignatureHandler.getLastGlobalTransactionId();
            System.out.println("Receipt sent successfully. Global Transaction ID: " + transactionId);
            
        } catch (Exception e) {
            // The transaction ID is also captured on error responses (SOAP Fault)
            String failedTxId = WSSecuritySignatureHandler.getLastGlobalTransactionId();
            System.err.println("Communication error (Transaction ID: " + failedTxId + "): " + e.getMessage());
            throw e;
        } finally {
            // Important: Clean up the ThreadLocal variable after the request completes
            WSSecuritySignatureHandler.clearLastGlobalTransactionId();
        }
    }
}
```

### 2. Usage for SÚKL, ČSSZ, and Other Services (with Timestamp)

If you are integrating with a service that requires a signed `<wsu:Timestamp>` element (e.g., SÚKL eRecept or ČSSZ eNeschopenka), use the overloaded constructor:

```java
// useSha256 = true (RSA-SHA256), includeTimestamp = true (adds <wsu:Timestamp> valid for 5 minutes)
WSSecuritySignatureHandler suklHandler = new WSSecuritySignatureHandler(
        p12Bytes, 
        password, 
        true,  // useSha256
        true   // includeTimestamp
);
```

### 3. Validating Inbound Responses in JAX-WS Handler Chain

You can combine `WSSecuritySignatureHandler` and `WSSecuritySignatureValidator` in the same handler chain to automatically sign outbound requests and verify the digital signature of inbound server responses:

```java
import cz.b2b.ext.crypto.WSSecuritySignatureHandler;
import cz.b2b.ext.crypto.WSSecuritySignatureValidator;
import jakarta.xml.ws.BindingProvider;
import jakarta.xml.ws.handler.Handler;

import java.io.FileInputStream;
import java.io.InputStream;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;

// 1. Load your TrustStore (.p12 or .jks) containing trusted CA certificates
KeyStore trustStore = KeyStore.getInstance("PKCS12");
try (InputStream is = new FileInputStream("truststore.p12")) {
    trustStore.load(is, "truststorePassword".toCharArray());
}

// 2. Register both handlers: signer for outbound requests, validator for inbound responses
BindingProvider bp = (BindingProvider) port;
List<Handler> handlerChain = new ArrayList<>(bp.getBinding().getHandlerChain());
handlerChain.add(new WSSecuritySignatureHandler(p12Bytes, password));
handlerChain.add(new WSSecuritySignatureValidator(trustStore, true)); // checks validity & trust chain
bp.getBinding().setHandlerChain(handlerChain);
```

### 4. Standalone Validation of a `SOAPMessage`

If you need to validate a raw `SOAPMessage` manually (e.g., on the server side or in unit tests), call `validate(SOAPMessage)` directly:

```java
import cz.b2b.ext.crypto.WSSecuritySignatureValidator;
import jakarta.xml.soap.MessageFactory;
import jakarta.xml.soap.MimeHeaders;
import jakarta.xml.soap.SOAPConstants;
import jakarta.xml.soap.SOAPMessage;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Duration;

// Parse raw XML into a SOAPMessage
MessageFactory mf = MessageFactory.newInstance(SOAPConstants.SOAP_1_1_PROTOCOL);
SOAPMessage soapMessage = mf.createMessage(
        new MimeHeaders(),
        new ByteArrayInputStream(signedXmlString.getBytes(StandardCharsets.UTF_8))
);

// Initialize validator with full configuration
WSSecuritySignatureValidator validator = new WSSecuritySignatureValidator(
        trustStore,              // TrustStore for PKIX validation (or null to skip)
        true,                    // Check X.509 certificate expiration
        Duration.ofSeconds(60),  // Clock skew tolerance for <wsu:Timestamp>
        true                     // Require signature (throws SecurityException if missing)
);

// Validate signature and retrieve the signer's X.509 certificate
X509Certificate signerCert = validator.validate(soapMessage);
if (signerCert != null) {
    System.out.println("Signature is valid. Signed by: " + signerCert.getSubjectX500Principal());
}
```

