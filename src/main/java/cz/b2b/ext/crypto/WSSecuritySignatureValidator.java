package cz.b2b.ext.crypto;

import jakarta.xml.soap.*;
import jakarta.xml.ws.handler.MessageContext;
import jakarta.xml.ws.handler.soap.SOAPHandler;
import jakarta.xml.ws.handler.soap.SOAPMessageContext;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.crypto.*;
import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.namespace.QName;
import java.io.ByteArrayInputStream;
import java.security.Key;
import java.security.KeyStore;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Obecný JAX-WS {@link SOAPHandler} a samostatný validátor pro ověřování
 * digitálních podpisů příchozích SOAP zpráv podle specifikace OASIS WS-Security
 * 1.0 (X.509 Certificate Token Profile).
 * <p>
 * Validátor kontroluje integritu podepsaných částí zprávy (např.
 * {@code <soap:Body>} a {@code <wsu:Timestamp>}), ověřuje časovou platnost
 * razítka {@code <wsu:Timestamp>}, načítá podpisový X.509 certifikát z
 * {@code <wsse:BinarySecurityToken>} nebo {@code <ds:X509Data>} a volitelně
 * ověřuje certifikační řetězec vůči zadanému {@link KeyStore} (TrustStore).
 * </p>
 */
public class WSSecuritySignatureValidator implements SOAPHandler<SOAPMessageContext> {

    /**
     * Základní URI prefix pro jmenné prostory a identifikátory standardu OASIS
     * WS-Security 1.0.
     */
    private static final String OASIS_BASE = "http" + "://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-";
    /**
     * Jmenný prostor pro bezpečnostní rozšíření WS-Security ({@code wsse}).
     */
    private static final String WSSE_NS = OASIS_BASE + "wssecurity-secext-1.0.xsd";
    /**
     * Jmenný prostor pro pomocné utility a identifikátory WS-Security
     * ({@code wsu}).
     */
    private static final String WSU_NS = OASIS_BASE + "wssecurity-utility-1.0.xsd";
    /**
     * Identifikátor typu bezpečnostního tokenu pro X.509 v3 certifikát.
     */
    private static final String X509_TOKEN_TYPE = OASIS_BASE + "x509-token-profile-1.0#X509v3";

    /**
     * Úložiště důvěryhodných kořenových a vydavatelských certifikátů (TrustStore),
     * vůči kterému se ověřuje podpisový certifikát protistrany. Pokud je
     * {@code null}, ověření řetězce důvěry se přeskočí.
     */
    private final KeyStore trustStore;
    /**
     * Příznak určující, zda se má kontrolovat aktuální časová platnost
     * podpisového X.509 certifikátu ({@link X509Certificate#checkValidity()}).
     */
    private final boolean checkCertificateValidity;
    /**
     * Časová tolerance pro vyhodnocení platnosti elementů {@code <wsu:Created>}
     * a {@code <wsu:Expires>} proti případnému posunu systémových hodin mezi
     * klientem a serverem.
     */
    private final Duration clockSkewTolerance;
    /**
     * Příznak určující, zda je digitální podpis v příchozí SOAP zprávě
     * povinný. Pokud je {@code false} a zpráva neobsahuje hlavičku
     * {@code <wsse:Security>}, metoda {@link #validate(SOAPMessage)} vrátí
     * {@code null} bez vyhození výjimky.
     */
    private final boolean requireSignature;

    /**
     * Vytvoří novou instanci validátoru s výchozím nastavením (podpis není
     * povinný, bez ověření vůči TrustStore, se zapnutou kontrolou časové
     * platnosti certifikátu a s tolerancí časového posunu 60 sekund).
     */
    public WSSecuritySignatureValidator() {
        this(null, true, Duration.ofSeconds(60), false);
    }

    /**
     * Vytvoří novou instanci validátoru se zadanou povinností podpisu a
     * výchozím nastavením pro ostatní parametry (bez TrustStore, kontrola
     * platnosti certifikátu zapnuta, tolerance 60 sekund).
     *
     * @param requireSignature {@code true}, pokud musí příchozí zpráva
     * povinně obsahovat digitální podpis; {@code false}, pokud se má podpis
     * ověřit pouze tehdy, když je přítomen.
     */
    public WSSecuritySignatureValidator(boolean requireSignature) {
        this(null, true, Duration.ofSeconds(60), requireSignature);
    }

    /**
     * Vytvoří novou instanci validátoru s volitelným TrustStore a výchozí
     * tolerancí časového posunu 60 sekund (podpis není povinný, pokud chybí
     * {@code <wsse:Security>}).
     *
     * @param trustStore Úložiště důvěryhodných kořenových/vydavatelských
     * certifikátů, nebo {@code null}, pokud se nemá řetězec důvěry ověřovat.
     * @param checkCertificateValidity {@code true} pro ověření časové platnosti
     * podpisového certifikátu, {@code false} pro přeskočení této kontroly.
     */
    public WSSecuritySignatureValidator(KeyStore trustStore, boolean checkCertificateValidity) {
        this(trustStore, checkCertificateValidity, Duration.ofSeconds(60), false);
    }

    /**
     * Vytvoří novou instanci validátoru s volitelným TrustStore, nastavením
     * povinnosti podpisu a výchozí tolerancí časového posunu 60 sekund.
     *
     * @param trustStore Úložiště důvěryhodných kořenových/vydavatelských
     * certifikátů, nebo {@code null}, pokud se nemá řetězec důvěry ověřovat.
     * @param checkCertificateValidity {@code true} pro ověření časové platnosti
     * podpisového certifikátu, {@code false} pro přeskočení této kontroly.
     * @param requireSignature {@code true}, pokud musí příchozí zpráva
     * povinně obsahovat digitální podpis; {@code false}, pokud se má podpis
     * ověřit pouze tehdy, když je přítomen.
     */
    public WSSecuritySignatureValidator(KeyStore trustStore, boolean checkCertificateValidity, boolean requireSignature) {
        this(trustStore, checkCertificateValidity, Duration.ofSeconds(60), requireSignature);
    }

    /**
     * Vytvoří novou instanci validátoru s kompletní konfigurací ověřování
     * certifikátu, časové tolerance a povinnosti podpisu.
     *
     * @param trustStore Úložiště důvěryhodných kořenových/vydavatelských
     * certifikátů, nebo {@code null}, pokud se nemá řetězec důvěry ověřovat.
     * @param checkCertificateValidity {@code true} pro ověření časové platnosti
     * podpisového certifikátu, {@code false} pro přeskočení této kontroly.
     * @param clockSkewTolerance Maximální povolená odchylka systémového času
     * při kontrole {@code <wsu:Timestamp>} (při {@code null} se použije nulová
     * tolerance).
     * @param requireSignature {@code true}, pokud musí příchozí zpráva
     * povinně obsahovat digitální podpis; {@code false}, pokud se má podpis
     * ověřit pouze tehdy, když je přítomen.
     */
    public WSSecuritySignatureValidator(KeyStore trustStore, boolean checkCertificateValidity, Duration clockSkewTolerance, boolean requireSignature) {
        this.trustStore = trustStore;
        this.checkCertificateValidity = checkCertificateValidity;
        this.clockSkewTolerance = (clockSkewTolerance != null) ? clockSkewTolerance : Duration.ZERO;
        this.requireSignature = requireSignature;
    }

    /**
     * Ověří WS-Security digitální podpis v zadané SOAP zprávě, zkontroluje
     * případné časové razítko {@code <wsu:Timestamp>} a platnost podpisového
     * X.509 certifikátu.
     *
     * @param soapMessage Příchozí SOAP zpráva obsahující hlavičku
     * {@code <wsse:Security>}.
     * @return Ověřený {@link X509Certificate} podepisující strany, nebo
     * {@code null}, pokud zpráva podpis neobsahuje a
     * {@code requireSignature} je {@code false}.
     * @throws SecurityException Pokud je podpis povinný a chybí, podpis je
     * neplatný nebo vypršela platnost časového razítka.
     * @throws Exception Pokud dojde k chybě při zpracování DOM stromu,
     * kryptografickém ověření nebo validaci certifikátu.
     */
    public X509Certificate validate(SOAPMessage soapMessage) throws Exception {
        SOAPPart soapPart = soapMessage.getSOAPPart();
        SOAPEnvelope envelope = soapPart.getEnvelope();
        SOAPHeader header = envelope.getHeader();

        if (header == null) {
            if (!requireSignature) {
                return null;
            }
            throw new SecurityException("SOAP zpráva neobsahuje hlavičku <soap:Header>.");
        }

        // 1. Registrace všech atributů wsu:Id v dokumentu jako XML ID
        registerWsuIds(envelope);

        // 2. Vyhledání <wsse:Security> a <ds:Signature>
        NodeList securityNodes = header.getElementsByTagNameNS(WSSE_NS, "Security");
        if (securityNodes.getLength() == 0) {
            if (!requireSignature) {
                return null;
            }
            throw new SecurityException("SOAP zpráva neobsahuje hlavičku <wsse:Security>.");
        }
        Element securityElem = (Element) securityNodes.item(0);

        NodeList signatureNodes = securityElem.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (signatureNodes.getLength() == 0) {
            throw new SecurityException("Hlavička <wsse:Security> neobsahuje element <ds:Signature>.");
        }
        Element signatureElem = (Element) signatureNodes.item(0);

        // 3. Kontrola expirace <wsu:Timestamp> (pokud je ve zprávě přítomen)
        validateTimestamp(securityElem);

        // 4. Extrakce X.509 certifikátu (<wsse:BinarySecurityToken> nebo <ds:X509Data>)
        X509KeySelector keySelector = new X509KeySelector(securityElem);

        DOMValidateContext valContext = new DOMValidateContext(keySelector, signatureElem);
        valContext.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);

        XMLSignatureFactory sigFactory = XMLSignatureFactory.getInstance("DOM");
        XMLSignature signature = sigFactory.unmarshalXMLSignature(valContext);

        // 5. Kryptografické ověření podpisu a všech referencí
        boolean isValid = signature.validate(valContext);
        if (!isValid) {
            boolean sigValueValid = signature.getSignatureValue().validate(valContext);
            throw new SecurityException("Neplatný XML-DSig podpis SOAP zprávy (SignatureValue valid=" + sigValueValid + ").");
        }

        X509Certificate signerCert = keySelector.getValidatedCertificate();
        if (signerCert == null) {
            throw new SecurityException("Nepodařilo se získat podpisový X.509 certifikát ze zprávy.");
        }

        // 6. Kontrola časové platnosti certifikátu
        if (checkCertificateValidity) {
            signerCert.checkValidity();
        }

        // 7. Volitelné ověření certifikátu proti TrustStore
        if (trustStore != null) {
            verifyCertificateAgainstTrustStore(signerCert, trustStore);
        }

        return signerCert;
    }

    /**
     * Zkontroluje časovou platnost elementu {@code <wsu:Timestamp>} uvnitř
     * hlavičky {@code <wsse:Security>}, pokud je ve zprávě přítomen. Ověřuje,
     * zda čas vytvoření ({@code <wsu:Created>}) neleží v budoucnosti a zda čas
     * expirace ({@code <wsu:Expires>}) již neuplynul (s ohledem na
     * {@link #clockSkewTolerance}).
     *
     * @param securityElem DOM element {@code <wsse:Security>}.
     * @throws SecurityException Pokud je časové razítko v budoucnosti nebo již
     * vypršelo.
     */
    private void validateTimestamp(Element securityElem) {
        NodeList tsNodes = securityElem.getElementsByTagNameNS(WSU_NS, "Timestamp");
        if (tsNodes.getLength() == 0) {
            return; // Timestamp není ve zprávě přítomen
        }

        Element tsElem = (Element) tsNodes.item(0);
        Instant now = Instant.now();

        NodeList createdNodes = tsElem.getElementsByTagNameNS(WSU_NS, "Created");
        if (createdNodes.getLength() > 0) {
            String createdStr = createdNodes.item(0).getTextContent().trim();
            Instant created = Instant.parse(createdStr);
            if (created.isAfter(now.plus(clockSkewTolerance))) {
                throw new SecurityException("Časové razítko <wsu:Created> je v budoucnosti: " + createdStr);
            }
        }

        NodeList expiresNodes = tsElem.getElementsByTagNameNS(WSU_NS, "Expires");
        if (expiresNodes.getLength() > 0) {
            String expiresStr = expiresNodes.item(0).getTextContent().trim();
            Instant expires = Instant.parse(expiresStr);
            if (now.minus(clockSkewTolerance).isAfter(expires)) {
                throw new SecurityException("Platnost zprávy vypršela (<wsu:Expires>=" + expiresStr + ").");
            }
        }
    }

    /**
     * Projde celý DOM strom zprávy a zaregistruje všechny atributy
     * {@code wsu:Id} jako identifikátory typu XML ID, aby je
     * {@link DOMValidateContext} dokázal vyhledat při dereferencování odkazů
     * {@code URI="#..."}.
     *
     * @param root Kořenový element (typicky {@code <soap:Envelope>}).
     */
    private void registerWsuIds(Element root) {
        NodeList allElements = root.getElementsByTagName("*");
        for (int i = 0; i < allElements.getLength(); i++) {
            Element el = (Element) allElements.item(i);
            if (el.hasAttributeNS(WSU_NS, "Id")) {
                el.setIdAttributeNS(WSU_NS, "Id", true);
            }
        }
    }

    /**
     * Ověří certifikační cestu podpisového X.509 certifikátu vůči zadanému
     * úložišti důvěryhodných certifikátů ({@code trustStore}) pomocí algoritmu
     * PKIX.
     *
     * @param cert Podpisový certifikát extrahovaný ze SOAP zprávy.
     * @param trustStore Úložiště důvěryhodných kořenových a vydavatelských
     * certifikátů.
     * @throws Exception Pokud certifikát nebyl vydán důvěryhodnou autoritou v
     * {@code trustStore} nebo ověření PKIX selže.
     */
    private void verifyCertificateAgainstTrustStore(X509Certificate cert, KeyStore trustStore) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        CertPath certPath = cf.generateCertPath(Collections.singletonList(cert));

        PKIXParameters params = new PKIXParameters(trustStore);
        params.setRevocationEnabled(false);

        CertPathValidator validator = CertPathValidator.getInstance("PKIX");
        validator.validate(certPath, params);
    }

    /**
     * Interní implementace {@link KeySelector}, která z elementu
     * {@code <ds:KeyInfo>} extrahuje veřejný klíč a podpisový X.509 certifikát
     * buď přímo z {@code <ds:X509Data>}, nebo prostřednictvím odkazu
     * {@code <wsse:SecurityTokenReference>} na
     * {@code <wsse:BinarySecurityToken>}.
     */
    private static class X509KeySelector extends KeySelector {

        /**
         * DOM element {@code <wsse:Security>}, ve kterém se vyhledávají tokeny
         * {@code <wsse:BinarySecurityToken>}.
         */
        private final Element securityElem;
        /**
         * Extrahovaný podpisový X.509 certifikát uložený pro následnou kontrolu
         * platnosti a řetězce důvěry.
         */
        private X509Certificate certificate;

        /**
         * Vytvoří novou instanci selektoru klíčů pro zadanou hlavičku
         * {@code <wsse:Security>}.
         *
         * @param securityElem DOM element {@code <wsse:Security>}.
         */
        public X509KeySelector(Element securityElem) {
            this.securityElem = securityElem;
        }

        /**
         * Vrátí X.509 certifikát nalezený během výběru ověřovacího klíče.
         *
         * @return Nalezený {@link X509Certificate}, nebo {@code null}, pokud
         * nebyl certifikát nalezen.
         */
        public X509Certificate getValidatedCertificate() {
            return certificate;
        }

        /**
         * Vyhledá a vrátí veřejný klíč pro ověření XML podpisu z elementu
         * {@code <ds:KeyInfo>}.
         *
         * @param keyInfo Struktura {@code <ds:KeyInfo>} z podpisu.
         * @param purpose Účel použití klíče (očekává se ověření podpisu).
         * @param method Algoritmus podpisu.
         * @param context Kontext kryptografické operace.
         * @return Výsledek obsahující veřejný klíč z nalezeného X.509
         * certifikátu.
         * @throws KeySelectorException Pokud element {@code <ds:KeyInfo>} chybí
         * nebo neobsahuje platný odkaz na X.509 certifikát.
         */
        @Override
        public KeySelectorResult select(KeyInfo keyInfo, Purpose purpose, AlgorithmMethod method, XMLCryptoContext context)
                throws KeySelectorException {
            if (keyInfo == null) {
                throw new KeySelectorException("Chybí element <ds:KeyInfo>.");
            }

            try {
                for (XMLStructure structure : keyInfo.getContent()) {
                    // Varianta A: Certifikát přímo uvnitř <ds:X509Data>
                    if (structure instanceof X509Data x509Data) {
                        for (Object content : x509Data.getContent()) {
                            if (content instanceof X509Certificate cert) {
                                this.certificate = cert;
                                final Key publicKey = cert.getPublicKey();
                                return () -> publicKey;
                            }
                        }
                    }

                    // Varianta B: Odkaz <wsse:SecurityTokenReference> na <wsse:BinarySecurityToken>
                    if (structure instanceof DOMStructure domStructure) {
                        Node node = domStructure.getNode();
                        if (node instanceof Element strElem
                                && WSSE_NS.equals(strElem.getNamespaceURI())
                                && "SecurityTokenReference".equals(strElem.getLocalName())) {

                            NodeList refNodes = strElem.getElementsByTagNameNS(WSSE_NS, "Reference");
                            if (refNodes.getLength() > 0) {
                                Element refElem = (Element) refNodes.item(0);
                                String uri = refElem.getAttribute("URI");
                                if (uri != null && uri.startsWith("#")) {
                                    String bstId = uri.substring(1);
                                    X509Certificate cert = findBinarySecurityToken(bstId);
                                    if (cert != null) {
                                        this.certificate = cert;
                                        final Key publicKey = cert.getPublicKey();
                                        return () -> publicKey;
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (Exception e) {
                throw new KeySelectorException("Chyba při načítání X.509 certifikátu z <ds:KeyInfo>", e);
            }

            throw new KeySelectorException("Nepodařilo se nalézt podpisový X.509 certifikát ani v <wsse:BinarySecurityToken>, ani v <ds:X509Data>.");
        }

        /**
         * Vyhledá element {@code <wsse:BinarySecurityToken>} podle zadaného
         * atributu {@code wsu:Id} a dekóduje z něj X.509 certifikát.
         *
         * @param id Hodnota identifikátoru {@code wsu:Id} (bez úvodního znaku
         * {@code #}).
         * @return Dekódovaný {@link X509Certificate}, nebo {@code null}, pokud
         * token s daným ID neexistuje.
         * @throws Exception Pokud má token nepodporovaný {@code ValueType} nebo
         * poškozená Base64 data.
         */
        private X509Certificate findBinarySecurityToken(String id) throws Exception {
            NodeList bstNodes = securityElem.getElementsByTagNameNS(WSSE_NS, "BinarySecurityToken");
            for (int i = 0; i < bstNodes.getLength(); i++) {
                Element bstElem = (Element) bstNodes.item(i);
                String currentId = bstElem.getAttributeNS(WSU_NS, "Id");
                if (id.equals(currentId)) {
                    String valueType = bstElem.getAttribute("ValueType");
                    if (!valueType.isEmpty() && !X509_TOKEN_TYPE.equals(valueType)) {
                        throw new SecurityException("Nepodporovaný ValueType tokenu: " + valueType);
                    }
                    String base64Cert = bstElem.getTextContent().replaceAll("\\s+", "");
                    byte[] certBytes = Base64.getDecoder().decode(base64Cert);
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
                }
            }
            return null;
        }
    }

    /**
     * Zpracovává SOAP zprávy v rámci JAX-WS řetězce handlerů.
     * <p>
     * Odchozí zprávy ponechává beze změny a u příchozích zpráv automaticky
     * spouští ověření digitálního podpisu metodou
     * {@link #validate(SOAPMessage)}.
     * </p>
     *
     * @param context Kontext aktuální SOAP zprávy.
     * @return Vždy {@code true}, aby zpracování zprávy pokračovalo dál v
     * řetězci.
     * @throws RuntimeException Pokud ověření podpisu příchozí SOAP zprávy
     * selže.
     */
    @Override
    public boolean handleMessage(SOAPMessageContext context) {
        Boolean outbound = (Boolean) context.get(MessageContext.MESSAGE_OUTBOUND_PROPERTY);
        if (outbound != null && !outbound) {
            try {
/*
                SOAPMessage message = context.getMessage();

                // Výpis přijaté SOAP zprávy před samotnou validací
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                message.writeTo(out);
                System.out.println("=== PŘIJATÝ SOAP ===");
                System.out.println(out.toString(java.nio.charset.StandardCharsets.UTF_8));
                System.out.println("====================");
*/
               validate(context.getMessage());
            } catch (Exception e) {
                throw new RuntimeException("Ověření WS-Security podpisu příchozí zprávy selhalo", e);
            }
        }
        return true;
    }

    /**
     * Zpracovává chybové SOAP odpovědi (SOAP Fault). Protože chybové zprávy
     * servery obvykle nepodepisují, zpracování pokračuje bez ověření podpisu.
     *
     * @param context Kontext chybové SOAP zprávy.
     * @return Vždy {@code true}.
     */
    @Override
    public boolean handleFault(SOAPMessageContext context) {
        return true;
    }

    /**
     * Vrací množinu kvalifikovaných názvů SOAP hlaviček, které tento handler
     * zpracovává. Slouží JAX-WS běhovému prostředí k vyhodnocení atributu
     * {@code soap:mustUnderstand}.
     *
     * @return Množina obsahující kvalifikovaný název hlavičky
     * {@code <wsse:Security>}.
     */
    @Override
    public Set<QName> getHeaders() {
        return Collections.singleton(new QName(WSSE_NS, "Security"));
    }

    /**
     * Uvolní případné zdroje na konci životního cyklu zpracování zprávy (v této
     * implementaci prázdné).
     *
     * @param context Kontext zprávy.
     */
    @Override
    public void close(MessageContext context) {
    }
}

/*
POUZITI:
---------------------
---------------------

1. Samostatné ověření SOAPMessage (např. v unit testu nebo při příjmu zprávy)
---------------------
WSSecuritySignatureValidator validator = new WSSecuritySignatureValidator();
X509Certificate signerCert = validator.validate(soapMessage);
System.out.println("Podpis je platný. Podepsal: " + signerCert.getSubjectX500Principal());


2. Ověření přímo ze XML Stringu (např. při testování vašeho WSSecuritySignatureHandler)
---------------------
MessageFactory mf = MessageFactory.newInstance(SOAPConstants.SOAP_1_1_PROTOCOL);
SOAPMessage soapMessage = mf.createMessage(
        new MimeHeaders(),
        new ByteArrayInputStream(signedXmlString.getBytes(StandardCharsets.UTF_8))
);
WSSecuritySignatureValidator validator = new WSSecuritySignatureValidator();
X509Certificate signerCert = validator.validate(soapMessage);


3. Použití jako součást JAX-WS řetězce handlerů (podepíše request i ověří odpověď)
---------------------
List<Handler> handlerChain = new ArrayList<>();
handlerChain.add(new WSSecuritySignatureHandler(p12Bytes, password));
handlerChain.add(new WSSecuritySignatureValidator(trustStore, true));
((BindingProvider) port).getBinding().setHandlerChain(handlerChain);


4. Načtení TrustStore z .jks nebo .p12 souboru (pokud chcete ověřovat i vydavatele / kořenovou CA)
---------------------
KeyStore trustStore = KeyStore.getInstance("PKCS12");
try (InputStream is = new FileInputStream("truststore.p12")) {
    trustStore.load(is, "heslo".toCharArray());
}

// Ověří podpis, časovou platnost certifikátu i řetězec důvěry vůči trustStore
WSSecuritySignatureValidator validator = new WSSecuritySignatureValidator(trustStore, true);
X509Certificate signerCert = validator.validate(soapMessage);

 */
