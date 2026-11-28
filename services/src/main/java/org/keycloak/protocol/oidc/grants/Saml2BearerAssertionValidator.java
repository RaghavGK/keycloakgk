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
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

import javax.xml.datatype.XMLGregorianCalendar;

import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.dom.saml.v2.assertion.AudienceRestrictionType;
import org.keycloak.dom.saml.v2.assertion.ConditionsType;
import org.keycloak.dom.saml.v2.assertion.NameIDType;
import org.keycloak.dom.saml.v2.assertion.SubjectConfirmationDataType;
import org.keycloak.dom.saml.v2.assertion.SubjectConfirmationType;
import org.keycloak.dom.saml.v2.assertion.SubjectType;
import org.keycloak.rotation.KeyLocator;
import org.keycloak.saml.common.constants.JBossSAMLConstants;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;
import org.keycloak.saml.common.util.DocumentUtil;
import org.keycloak.saml.processing.api.saml.v2.sig.SAML2Signature;
import org.keycloak.saml.processing.core.parsers.saml.SAMLParser;
import org.keycloak.saml.processing.core.saml.v2.util.XMLTimeUtil;
import org.keycloak.saml.processing.core.util.XMLSignatureUtil;
import org.keycloak.saml.validators.ConditionsValidator;
import org.keycloak.saml.validators.DestinationValidator;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * Validation of SAML 2.0 assertions used as authorization grants according to
 * <a href="https://datatracker.ietf.org/doc/html/rfc7522#section-3">RFC 7522, Section 3</a>.
 */
public class Saml2BearerAssertionValidator {

    public static final String BEARER_CONFIRMATION_METHOD = JBossSAMLURIConstants.SUBJECT_CONFIRMATION_BEARER.get();

    public static class InvalidAssertionException extends Exception {
        public InvalidAssertionException(String message) {
            super(message);
        }

        public InvalidAssertionException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public record ParsedAssertion(Element element, AssertionType assertion) {

        public String getIssuer() {
            return assertion.getIssuer() == null ? null : assertion.getIssuer().getValue();
        }

        public NameIDType getSubjectNameID() {
            SubjectType subject = assertion.getSubject();
            if (subject == null || subject.getSubType() == null) {
                return null;
            }
            return subject.getSubType().getBaseID() instanceof NameIDType nameID ? nameID : null;
        }
    }

    private final Set<URI> allowedAudiences = new LinkedHashSet<>();
    private final Set<URI> tokenEndpoints;
    private final int clockSkewInMillis;
    private final DestinationValidator destinationValidator;

    public Saml2BearerAssertionValidator(Set<URI> tokenEndpoints, Set<URI> allowedAudiences, int clockSkewInMillis, DestinationValidator destinationValidator) {
        this.tokenEndpoints = Set.copyOf(tokenEndpoints);
        this.allowedAudiences.addAll(allowedAudiences);
        this.allowedAudiences.addAll(tokenEndpoints);
        this.clockSkewInMillis = clockSkewInMillis;
        this.destinationValidator = destinationValidator;
    }

    /**
     * Decodes the {@code assertion} grant parameter (base64url encoded, see RFC 7522 Section 2.1) and parses
     * the single SAML 2.0 {@code <Assertion>} it contains.
     */
    public static ParsedAssertion parse(String encodedAssertion) throws InvalidAssertionException {
        if (encodedAssertion == null || encodedAssertion.isBlank()) {
            throw new InvalidAssertionException("Missing assertion");
        }

        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(encodedAssertion.trim());
        } catch (IllegalArgumentException e) {
            try {
                decoded = Base64.getMimeDecoder().decode(encodedAssertion.trim());
            } catch (IllegalArgumentException e2) {
                throw new InvalidAssertionException("Assertion is not base64url encoded", e);
            }
        }

        try {
            Document document = DocumentUtil.getDocument(new String(decoded, StandardCharsets.UTF_8));
            Element element = document.getDocumentElement();
            if (!JBossSAMLURIConstants.ASSERTION_NSURI.get().equals(element.getNamespaceURI())
                    || !JBossSAMLConstants.ASSERTION.get().equals(element.getLocalName())) {
                throw new InvalidAssertionException("Expected a single SAML 2.0 Assertion");
            }

            Object parsed = SAMLParser.getInstance().parse(document);
            if (!(parsed instanceof AssertionType assertion)) {
                throw new InvalidAssertionException("Expected a single SAML 2.0 Assertion");
            }
            return new ParsedAssertion(element, assertion);
        } catch (InvalidAssertionException e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidAssertionException("Unable to parse assertion", e);
        }
    }

    /**
     * Verifies that the assertion element carries an enveloped signature that covers the assertion itself
     * and that is valid for one of the keys of the issuer.
     */
    public void verifySignature(ParsedAssertion parsed, KeyLocator keyLocator) throws InvalidAssertionException {
        Element element = parsed.element();
        SAML2Signature.configureIdAttribute(element);

        Element signature = XMLSignatureUtil.getSignature(element);
        if (signature == null || signature.getParentNode() != element) {
            throw new InvalidAssertionException("Assertion is not signed");
        }

        Set<Node> signedNodes = new HashSet<>();
        boolean valid;
        try {
            valid = XMLSignatureUtil.validateSingleNode(signature, keyLocator, signedNodes);
        } catch (Exception e) {
            throw new InvalidAssertionException("Invalid assertion signature", e);
        }

        if (!valid || !signedNodes.contains(element)) {
            throw new InvalidAssertionException("Invalid assertion signature");
        }
    }

    /**
     * Validates the assertion content as per RFC 7522 Section 3. Signature is validated separately.
     *
     * @return the time after which the assertion must not be accepted anymore
     */
    public XMLGregorianCalendar validate(ParsedAssertion parsed) throws InvalidAssertionException {
        AssertionType assertion = parsed.assertion();

        if (parsed.getIssuer() == null || parsed.getIssuer().isBlank()) {
            throw new InvalidAssertionException("Missing assertion issuer");
        }

        if (assertion.getID() == null || assertion.getID().isBlank()) {
            throw new InvalidAssertionException("Missing assertion ID");
        }

        SubjectType subject = assertion.getSubject();
        if (subject == null || subject.getSubType() == null) {
            throw new InvalidAssertionException("Missing assertion subject");
        }
        if (subject.getSubType().getEncryptedID() != null) {
            throw new InvalidAssertionException("Encrypted subject identifiers are not supported");
        }

        ConditionsType conditions = assertion.getConditions();
        validateAudienceRestriction(conditions);

        XMLGregorianCalendar conditionsNotOnOrAfter = conditions.getNotOnOrAfter();
        XMLGregorianCalendar expiration = validateBearerSubjectConfirmation(subject, conditionsNotOnOrAfter != null);
        if (conditionsNotOnOrAfter != null && (expiration == null || conditionsNotOnOrAfter.compare(expiration) < 0)) {
            expiration = conditionsNotOnOrAfter;
        }
        if (expiration == null) {
            throw new InvalidAssertionException("Assertion does not have an expiry");
        }

        boolean conditionsValid = new ConditionsValidator.Builder(assertion.getID(), conditions, destinationValidator)
                .clockSkewInMillis(clockSkewInMillis)
                .addAllowedAudience(allowedAudiences.toArray(URI[]::new))
                .build()
                .isValid();
        if (!conditionsValid) {
            throw new InvalidAssertionException("Assertion conditions are not valid or the assertion has expired");
        }

        return expiration;
    }

    private void validateAudienceRestriction(ConditionsType conditions) throws InvalidAssertionException {
        if (conditions == null || conditions.getConditions() == null) {
            throw new InvalidAssertionException("Assertion does not contain an audience restriction");
        }

        boolean audienceRestrictionPresent = conditions.getConditions().stream()
                .anyMatch(AudienceRestrictionType.class::isInstance);
        if (!audienceRestrictionPresent) {
            throw new InvalidAssertionException("Assertion does not contain an audience restriction");
        }
    }

    private XMLGregorianCalendar validateBearerSubjectConfirmation(SubjectType subject, boolean conditionsHaveExpiry) throws InvalidAssertionException {
        XMLGregorianCalendar now = XMLTimeUtil.getIssueInstant();
        boolean bearerFound = false;
        boolean boundByConditionsOnly = false;
        XMLGregorianCalendar latestNotOnOrAfter = null;

        for (SubjectConfirmationType confirmation : subject.getConfirmation()) {
            if (!BEARER_CONFIRMATION_METHOD.equals(confirmation.getMethod())) {
                continue;
            }
            bearerFound = true;

            SubjectConfirmationDataType data = confirmation.getSubjectConfirmationData();
            if (data == null) {
                boundByConditionsOnly |= conditionsHaveExpiry;
                continue;
            }

            XMLGregorianCalendar notOnOrAfter = data.getNotOnOrAfter();
            if (notOnOrAfter == null || data.getRecipient() == null) {
                continue;
            }
            if (tokenEndpoints.stream().noneMatch(endpoint -> destinationValidator.validate(endpoint, data.getRecipient()))) {
                continue;
            }

            XMLGregorianCalendar notBefore = data.getNotBefore();
            if (XMLTimeUtil.isValid(now, XMLTimeUtil.subtract(notBefore, clockSkewInMillis), XMLTimeUtil.add(notOnOrAfter, clockSkewInMillis))) {
                if (latestNotOnOrAfter == null || notOnOrAfter.compare(latestNotOnOrAfter) > 0) {
                    latestNotOnOrAfter = notOnOrAfter;
                }
            }
        }

        if (boundByConditionsOnly) {
            return null;
        }
        if (latestNotOnOrAfter != null) {
            return latestNotOnOrAfter;
        }

        throw new InvalidAssertionException(bearerFound
                ? "No valid bearer subject confirmation addressed to the token endpoint"
                : "Assertion does not contain a bearer subject confirmation");
    }
}
