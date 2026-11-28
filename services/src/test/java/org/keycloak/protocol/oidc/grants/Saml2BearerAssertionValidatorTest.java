/*
 * Copyright 2025 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.keycloak.protocol.oidc.grants;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.Set;

import javax.xml.crypto.dsig.CanonicalizationMethod;

import org.junit.BeforeClass;
import org.junit.Test;
import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.common.crypto.CryptoProvider;
import org.keycloak.protocol.oidc.grants.Saml2BearerAssertionValidator.InvalidAssertionException;
import org.keycloak.protocol.oidc.grants.Saml2BearerAssertionValidator.ParsedAssertion;
import org.keycloak.rotation.HardcodedKeyLocator;
import org.keycloak.saml.SignatureAlgorithm;
import org.keycloak.saml.common.util.DocumentUtil;
import org.keycloak.saml.processing.api.saml.v2.sig.SAML2Signature;
import org.keycloak.saml.validators.DestinationValidator;
import org.w3c.dom.Document;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;

public class Saml2BearerAssertionValidatorTest {

    private static final String ISSUER = "https://idp.example.org/saml";
    private static final String TOKEN_ENDPOINT = "https://kc.example.org/realms/test/protocol/openid-connect/token";
    private static final String BACKEND_TOKEN_ENDPOINT = "https://kc.internal:8443/realms/test/protocol/openid-connect/token";
    private static final String REALM_ISSUER = "https://kc.example.org/realms/test";

    private static KeyPair idpKeys;
    private static KeyPair otherKeys;

    @BeforeClass
    public static void init() throws Exception {
        CryptoIntegration.init(CryptoProvider.class.getClassLoader());
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        idpKeys = generator.generateKeyPair();
        otherKeys = generator.generateKeyPair();
    }

    @Test
    public void validAssertion() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(sign(new AssertionBuilder().build(), idpKeys));

        assertEquals(ISSUER, parsed.getIssuer());
        assertEquals("alice", parsed.getSubjectNameID().getValue());

        validator().verifySignature(parsed, new HardcodedKeyLocator(idpKeys.getPublic()));
        assertNotNull(validator().validate(parsed));
    }

    @Test
    public void validAssertionWithRealmIssuerAudienceAndStandardBase64() throws Exception {
        String xml = new AssertionBuilder().audience(REALM_ISSUER).build();
        String standardBase64 = Base64.getEncoder().encodeToString(signToString(xml, idpKeys).getBytes(StandardCharsets.UTF_8));
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(standardBase64);

        validator().verifySignature(parsed, new HardcodedKeyLocator(idpKeys.getPublic()));
        assertNotNull(validator().validate(parsed));
    }

    @Test
    public void validAssertionWithExpiryOnlyInConditions() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(sign(new AssertionBuilder().withoutConfirmationData().build(), idpKeys));
        assertNotNull(validator().validate(parsed));
    }

    @Test
    public void assertionAddressedToBackendTokenEndpoint() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(new AssertionBuilder().audience(BACKEND_TOKEN_ENDPOINT).recipient(BACKEND_TOKEN_ENDPOINT).build()));
        assertNotNull(validator().validate(parsed));
    }

    @Test
    public void unsignedAssertionRejected() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(new AssertionBuilder().build()));
        assertThrows(InvalidAssertionException.class, () -> validator().verifySignature(parsed, new HardcodedKeyLocator(idpKeys.getPublic())));
    }

    @Test
    public void assertionSignedByUntrustedKeyRejected() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(sign(new AssertionBuilder().build(), otherKeys));
        assertThrows(InvalidAssertionException.class, () -> validator().verifySignature(parsed, new HardcodedKeyLocator(idpKeys.getPublic())));
    }

    @Test
    public void tamperedAssertionRejected() throws Exception {
        String signed = signToString(new AssertionBuilder().build(), idpKeys).replace(">alice<", ">mallory<");
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(signed));
        assertEquals("mallory", parsed.getSubjectNameID().getValue());
        assertThrows(InvalidAssertionException.class, () -> validator().verifySignature(parsed, new HardcodedKeyLocator(idpKeys.getPublic())));
    }

    @Test
    public void expiredAssertionRejected() throws Exception {
        Instant past = Instant.now().minusSeconds(3600);
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(new AssertionBuilder().notOnOrAfter(past).build()));
        assertThrows(InvalidAssertionException.class, () -> validator().validate(parsed));
    }

    @Test
    public void wrongAudienceRejected() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(new AssertionBuilder().audience("https://other.example.org").build()));
        assertThrows(InvalidAssertionException.class, () -> validator().validate(parsed));
    }

    @Test
    public void missingAudienceRestrictionRejected() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(new AssertionBuilder().audience(null).build()));
        assertThrows(InvalidAssertionException.class, () -> validator().validate(parsed));
    }

    @Test
    public void wrongRecipientRejected() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(new AssertionBuilder().recipient("https://other.example.org/token").build()));
        assertThrows(InvalidAssertionException.class, () -> validator().validate(parsed));
    }

    @Test
    public void nonBearerConfirmationRejected() throws Exception {
        ParsedAssertion parsed = Saml2BearerAssertionValidator.parse(encode(new AssertionBuilder().method("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key").build()));
        assertThrows(InvalidAssertionException.class, () -> validator().validate(parsed));
    }

    @Test
    public void nonAssertionDocumentRejected() {
        String response = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r\" Version=\"2.0\" IssueInstant=\"2025-01-01T00:00:00Z\"/>";
        assertThrows(InvalidAssertionException.class, () -> Saml2BearerAssertionValidator.parse(encode(response)));
        assertThrows(InvalidAssertionException.class, () -> Saml2BearerAssertionValidator.parse("%%%"));
    }

    private static Saml2BearerAssertionValidator validator() {
        return new Saml2BearerAssertionValidator(Set.of(URI.create(TOKEN_ENDPOINT), URI.create(BACKEND_TOKEN_ENDPOINT)), Set.of(URI.create(REALM_ISSUER)), 0,
                DestinationValidator.forProtocolMap(null));
    }

    private static String encode(String xml) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
    }

    private static String sign(String xml, KeyPair keys) throws Exception {
        return encode(signToString(xml, keys));
    }

    private static String signToString(String xml, KeyPair keys) throws Exception {
        Document doc = DocumentUtil.getDocument(xml);
        SAML2Signature signature = new SAML2Signature();
        signature.setSignatureMethod(SignatureAlgorithm.RSA_SHA256.getXmlSignatureMethod());
        signature.setDigestMethod(SignatureAlgorithm.RSA_SHA256.getXmlSignatureDigestMethod());
        signature.setNextSibling(signature.getNextSiblingOfIssuer(doc));
        signature.signSAMLDocument(doc, "kid", keys, CanonicalizationMethod.EXCLUSIVE);
        return DocumentUtil.getDocumentAsString(doc);
    }

    private static class AssertionBuilder {
        private Instant notOnOrAfter = Instant.now().plusSeconds(300);
        private String audience = TOKEN_ENDPOINT;
        private String recipient = TOKEN_ENDPOINT;
        private String method = Saml2BearerAssertionValidator.BEARER_CONFIRMATION_METHOD;
        private boolean confirmationData = true;

        AssertionBuilder notOnOrAfter(Instant notOnOrAfter) {
            this.notOnOrAfter = notOnOrAfter;
            return this;
        }

        AssertionBuilder audience(String audience) {
            this.audience = audience;
            return this;
        }

        AssertionBuilder recipient(String recipient) {
            this.recipient = recipient;
            return this;
        }

        AssertionBuilder method(String method) {
            this.method = method;
            return this;
        }

        AssertionBuilder withoutConfirmationData() {
            this.confirmationData = false;
            return this;
        }

        String build() {
            Instant now = Instant.now();
            String notBefore = now.minusSeconds(60).toString();
            String expiry = notOnOrAfter.toString();
            String audienceRestriction = audience == null ? ""
                    : "<saml:AudienceRestriction><saml:Audience>" + audience + "</saml:Audience></saml:AudienceRestriction>";
            String data = confirmationData
                    ? "<saml:SubjectConfirmationData NotOnOrAfter=\"" + expiry + "\" Recipient=\"" + recipient + "\"/>"
                    : "";
            return "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a" + System.nanoTime() + "\" Version=\"2.0\" IssueInstant=\"" + now + "\">"
                    + "<saml:Issuer>" + ISSUER + "</saml:Issuer>"
                    + "<saml:Subject>"
                    + "<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified\">alice</saml:NameID>"
                    + "<saml:SubjectConfirmation Method=\"" + method + "\">" + data + "</saml:SubjectConfirmation>"
                    + "</saml:Subject>"
                    + "<saml:Conditions NotBefore=\"" + notBefore + "\" NotOnOrAfter=\"" + expiry + "\">" + audienceRestriction + "</saml:Conditions>"
                    + "<saml:AuthnStatement AuthnInstant=\"" + now + "\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
                    + "</saml:Assertion>";
        }
    }
}
