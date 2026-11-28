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
import java.security.Key;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.xml.datatype.XMLGregorianCalendar;

import jakarta.ws.rs.core.Response;

import org.jboss.logging.Logger;

import org.keycloak.OAuth2Constants;
import org.keycloak.OAuthErrorException;
import org.keycloak.broker.saml.SAMLIdentityProviderConfig;
import org.keycloak.broker.saml.SAMLIdentityProviderFactory;
import org.keycloak.common.util.Time;
import org.keycloak.crypto.KeyUse;
import org.keycloak.dom.saml.v2.assertion.AssertionType;
import org.keycloak.dom.saml.v2.assertion.AttributeStatementType;
import org.keycloak.dom.saml.v2.assertion.AttributeType;
import org.keycloak.dom.saml.v2.assertion.NameIDType;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.keys.PublicKeyLoader;
import org.keycloak.keys.PublicKeyStorageProvider;
import org.keycloak.keys.PublicKeyStorageUtils;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.OIDCLoginProtocolService;
import org.keycloak.protocol.oidc.TokenManager;
import org.keycloak.protocol.saml.SamlMetadataKeyLocator;
import org.keycloak.protocol.saml.SamlMetadataPublicKeyLoader;
import org.keycloak.protocol.saml.SamlPrincipalType;
import org.keycloak.rotation.HardcodedKeyLocator;
import org.keycloak.rotation.KeyLocator;
import org.keycloak.saml.processing.core.util.XMLSignatureUtil;
import org.keycloak.saml.validators.DestinationValidator;
import org.keycloak.services.CorsErrorResponseException;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.AuthenticationSessionManager;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.managers.UserSessionManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;
import org.keycloak.urls.UrlType;
import org.keycloak.utils.StringUtil;

import static org.keycloak.authentication.authenticators.util.AuthenticatorUtils.getDisabledByBruteForceEventError;

/**
 * OAuth 2.0 SAML 2.0 Bearer Assertion Authorization Grant
 * https://datatracker.ietf.org/doc/html/rfc7522
 * <p>
 * The assertion must be issued and signed by an enabled SAML identity provider of the realm whose
 * {@code idpEntityId} matches the assertion issuer. The assertion subject is mapped to a realm user
 * through the user's federated identity link with that identity provider.
 */
public class Saml2BearerGrantType extends OAuth2GrantTypeBase {

    private static final Logger logger = Logger.getLogger(Saml2BearerGrantType.class);

    public static final String AUTH_METHOD = "saml2-bearer";

    private static final String REPLAY_KEY_PREFIX = "saml2-bearer-assertion:";

    private final DestinationValidator destinationValidator;

    public Saml2BearerGrantType(DestinationValidator destinationValidator) {
        this.destinationValidator = destinationValidator;
    }

    @Override
    public Response process(Context context) {
        setContext(context);

        event.detail(Details.AUTH_METHOD, AUTH_METHOD);

        if (!clientConfig.isSaml2BearerGrantEnabled()) {
            throw error(Errors.NOT_ALLOWED, OAuthErrorException.UNAUTHORIZED_CLIENT, "Client not allowed to use the SAML 2.0 bearer assertion grant");
        }

        if (client.isConsentRequired()) {
            event.detail(Details.REASON, "Client requires user consent");
            event.error(Errors.CONSENT_DENIED);
            throw new CorsErrorResponseException(cors, OAuthErrorException.INVALID_CLIENT, "Client requires user consent", Response.Status.BAD_REQUEST);
        }

        String encodedAssertion = formParams.getFirst(OAuth2Constants.ASSERTION);
        if (StringUtil.isBlank(encodedAssertion)) {
            event.detail(Details.REASON, "Missing parameter: " + OAuth2Constants.ASSERTION);
            event.error(Errors.INVALID_REQUEST);
            throw new CorsErrorResponseException(cors, OAuthErrorException.INVALID_REQUEST, "Missing parameter: " + OAuth2Constants.ASSERTION, Response.Status.BAD_REQUEST);
        }

        Saml2BearerAssertionValidator.ParsedAssertion parsed;
        try {
            parsed = Saml2BearerAssertionValidator.parse(encodedAssertion);
        } catch (Saml2BearerAssertionValidator.InvalidAssertionException e) {
            logger.debugf(e, "Invalid SAML 2.0 bearer assertion");
            throw error(Errors.INVALID_SAML_DOCUMENT, OAuthErrorException.INVALID_GRANT, e.getMessage());
        }

        String issuer = parsed.getIssuer();
        if (StringUtil.isBlank(issuer)) {
            throw error(Errors.INVALID_ISSUER, OAuthErrorException.INVALID_GRANT, "Missing assertion issuer");
        }

        SAMLIdentityProviderConfig idpConfig = findIdentityProvider(issuer);
        event.detail(Details.IDENTITY_PROVIDER, idpConfig.getAlias());

        Set<URI> tokenEndpoints = Stream.of(UrlType.FRONTEND, UrlType.BACKEND)
                .map(urlType -> OIDCLoginProtocolService.tokenUrl(session.getContext().getUri(urlType).getBaseUriBuilder()).build(realm.getName()))
                .collect(Collectors.toSet());
        String realmIssuer = Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName());
        Saml2BearerAssertionValidator validator = new Saml2BearerAssertionValidator(tokenEndpoints,
                Set.of(URI.create(realmIssuer)), 1000 * idpConfig.getAllowedClockSkew(), destinationValidator);

        XMLGregorianCalendar expiration;
        try {
            validator.verifySignature(parsed, getIdpKeyLocator(idpConfig));
        } catch (Saml2BearerAssertionValidator.InvalidAssertionException e) {
            logger.debugf(e, "Invalid signature of SAML 2.0 bearer assertion issued by '%s'", issuer);
            throw error(Errors.INVALID_SIGNATURE, OAuthErrorException.INVALID_GRANT, e.getMessage());
        }
        try {
            expiration = validator.validate(parsed);
        } catch (Saml2BearerAssertionValidator.InvalidAssertionException e) {
            logger.debugf(e, "Invalid SAML 2.0 bearer assertion issued by '%s'", issuer);
            throw error(Errors.INVALID_SAML_DOCUMENT, OAuthErrorException.INVALID_GRANT, e.getMessage());
        }

        preventReplay(parsed.assertion(), issuer, expiration, idpConfig);

        String principal = getPrincipal(parsed, idpConfig);
        if (StringUtil.isBlank(principal)) {
            throw error(Errors.INVALID_SAML_DOCUMENT, OAuthErrorException.INVALID_GRANT, "No principal found in the assertion");
        }
        event.detail(Details.IDENTITY_PROVIDER_USERNAME, principal);

        UserModel user = session.users().getUserByFederatedIdentity(realm, new FederatedIdentityModel(idpConfig.getAlias(), principal, principal));
        if (user == null) {
            throw error(Errors.USER_NOT_FOUND, OAuthErrorException.INVALID_GRANT, "No user linked to the assertion subject");
        }
        event.user(user);
        event.detail(Details.USERNAME, user.getUsername());

        if (!user.isEnabled()) {
            throw error(Errors.USER_DISABLED, OAuthErrorException.INVALID_GRANT, "User disabled");
        }

        String bruteForceError = getDisabledByBruteForceEventError(session.getProvider(BruteForceProtector.class), session, realm, user);
        if (bruteForceError != null) {
            throw error(bruteForceError, OAuthErrorException.INVALID_GRANT, "User temporarily disabled");
        }

        String scope = getRequestedScopes();

        RootAuthenticationSessionModel rootAuthSession = new AuthenticationSessionManager(session).createAuthenticationSession(realm, false);
        AuthenticationSessionModel authSession = rootAuthSession.createAuthenticationSession(client);

        authSession.setAuthenticatedUser(user);
        authSession.setProtocol(OIDCLoginProtocol.LOGIN_PROTOCOL);
        authSession.setAction(AuthenticatedClientSessionModel.Action.AUTHENTICATE.name());
        authSession.setClientNote(OIDCLoginProtocol.ISSUER, realmIssuer);
        authSession.setClientNote(OIDCLoginProtocol.SCOPE_PARAM, scope);
        session.getContext().setAuthenticationSession(authSession);

        AuthenticationManager.evaluateRequiredActionTriggers(session, authSession, request, event, realm, user);
        if (user.getRequiredActionsStream().findAny().isPresent() || !authSession.getRequiredActions().isEmpty()) {
            new AuthenticationSessionManager(session).removeAuthenticationSession(realm, authSession, false);
            throw error(Errors.RESOLVE_REQUIRED_ACTIONS, OAuthErrorException.INVALID_GRANT, "Account is not fully set up");
        }

        UserSessionModel userSession = new UserSessionManager(session).createUserSession(rootAuthSession.getId(), realm, user, user.getUsername(),
                clientConnection.getRemoteAddr(), AUTH_METHOD, false, null, idpConfig.getAlias() + "." + principal,
                UserSessionModel.SessionPersistenceState.PERSISTENT);
        event.session(userSession);

        userSession.setNote(Details.IDENTITY_PROVIDER, idpConfig.getAlias());
        userSession.setNote(Details.IDENTITY_PROVIDER_USERNAME, principal);

        AuthenticationManager.setClientScopesInSession(session, authSession);
        ClientSessionContext clientSessionCtx = TokenManager.attachAuthenticationSession(session, userSession, authSession);
        updateUserSessionFromClientAuth(userSession);

        String scopeParam = clientSessionCtx.getClientSession().getNote(OAuth2Constants.SCOPE);
        return createTokenResponse(user, userSession, clientSessionCtx, scopeParam, true, null);
    }

    @Override
    public EventType getEventType() {
        return EventType.LOGIN;
    }

    private SAMLIdentityProviderConfig findIdentityProvider(String issuer) {
        List<IdentityProviderModel> candidates = session.identityProviders()
                .getAllStream(Map.of(SAMLIdentityProviderConfig.IDP_ENTITY_ID, issuer), null, null)
                .filter(IdentityProviderModel::isEnabled)
                .filter(idp -> !idp.isLinkOnly())
                .filter(idp -> SAMLIdentityProviderFactory.PROVIDER_ID.equals(idp.getProviderId()))
                .filter(idp -> issuer.equals(idp.getConfig().get(SAMLIdentityProviderConfig.IDP_ENTITY_ID)))
                .toList();

        if (candidates.isEmpty()) {
            throw error(Errors.INVALID_ISSUER, OAuthErrorException.INVALID_GRANT, "Assertion issuer is not trusted");
        }
        if (candidates.size() > 1) {
            logger.warnf("Multiple SAML identity providers in realm '%s' are configured with the entity ID '%s'", realm.getName(), issuer);
            throw error(Errors.INVALID_ISSUER, OAuthErrorException.INVALID_GRANT, "Assertion issuer is ambiguous");
        }
        return new SAMLIdentityProviderConfig(candidates.get(0));
    }

    private KeyLocator getIdpKeyLocator(SAMLIdentityProviderConfig config) {
        if (StringUtil.isNotBlank(config.getMetadataDescriptorUrl()) && config.isUseMetadataDescriptorUrl()) {
            String modelKey = PublicKeyStorageUtils.getIdpModelCacheKey(realm.getId(), config.getInternalId());
            PublicKeyLoader keyLoader = new SamlMetadataPublicKeyLoader(session, config.getMetadataDescriptorUrl());
            PublicKeyStorageProvider keyStorage = session.getProvider(PublicKeyStorageProvider.class);
            return new SamlMetadataKeyLocator(modelKey, keyLoader, KeyUse.SIG, keyStorage);
        }

        List<Key> keys = new LinkedList<>();
        for (String signingCertificate : config.getSigningCertificates()) {
            try {
                X509Certificate cert = XMLSignatureUtil.getX509CertificateFromKeyInfoString(signingCertificate.replaceAll("\\s", ""));
                cert.checkValidity();
                keys.add(cert.getPublicKey());
            } catch (CertificateException e) {
                logger.warnf("Ignoring invalid signing certificate of identity provider '%s'", config.getAlias());
            } catch (Exception e) {
                logger.warnf(e, "Unable to parse signing certificate of identity provider '%s'", config.getAlias());
            }
        }
        return new HardcodedKeyLocator(keys);
    }

    private void preventReplay(AssertionType assertion, String issuer, XMLGregorianCalendar expiration, SAMLIdentityProviderConfig idpConfig) {
        long expiresAtMillis = expiration.toGregorianCalendar().getTimeInMillis();
        long expiresAtSeconds = (expiresAtMillis + 999) / 1000 + idpConfig.getAllowedClockSkew();
        long lifespan = Math.max(1, expiresAtSeconds - Time.currentTime());

        SingleUseObjectProvider singleUseStore = session.singleUseObjects();
        if (!singleUseStore.putIfAbsent(REPLAY_KEY_PREFIX + issuer + ":" + assertion.getID(), lifespan)) {
            throw error(Errors.INVALID_SAML_DOCUMENT, OAuthErrorException.INVALID_GRANT, "Assertion has already been used");
        }
    }

    private String getPrincipal(Saml2BearerAssertionValidator.ParsedAssertion parsed, SAMLIdentityProviderConfig config) {
        SamlPrincipalType principalType = config.getPrincipalType();
        if (principalType == null || principalType == SamlPrincipalType.SUBJECT) {
            NameIDType nameID = parsed.getSubjectNameID();
            return nameID == null ? null : nameID.getValue();
        }

        String principalAttribute = config.getPrincipalAttribute();
        return parsed.assertion().getAttributeStatements().stream()
                .map(AttributeStatementType::getAttributes)
                .flatMap(List::stream)
                .map(AttributeStatementType.ASTChoiceType::getAttribute)
                .filter(attribute -> principalType == SamlPrincipalType.ATTRIBUTE
                        ? Objects.equals(attribute.getName(), principalAttribute)
                        : Objects.equals(attribute.getFriendlyName(), principalAttribute))
                .map(AttributeType::getAttributeValue)
                .flatMap(List::stream)
                .filter(Objects::nonNull)
                .map(Object::toString)
                .findFirst()
                .orElse(null);
    }

    private CorsErrorResponseException error(String eventError, String oauthError, String description) {
        event.detail(Details.REASON, description);
        event.error(eventError);
        return new CorsErrorResponseException(cors, oauthError, description, Response.Status.BAD_REQUEST);
    }
}
