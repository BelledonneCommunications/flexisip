/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2025 Belledonne Communications SARL, All rights reserved.

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include "modules/module-auth-openid-connect.hh"

#include <memory>

#include <sofia-sip/auth_plugin.h>
#include <sofia-sip/sip_extra.h>
#include <sofia-sip/sip_status.h>

#include "agent.hh"
#include "exceptions/bad-configuration.hh"
#include "flexisip/utils/sip-uri.hh"
#include "module-authorization.hh"

using namespace std;

namespace flexisip {

namespace {

const auto sOpenIDConnectInfo = ModuleInfo<ModuleAuthOpenIDConnect>(
    "AuthOpenIDConnect",
    "The AuthOpenIDConnect module challenges SIP requests using OpenID Connect method.\n"
    "Activating this module requires enabling the Authorization module and disabling the Authentication module.\n",
    {"AuthTrustedHosts"},
    ModuleInfoBase::ModuleOid::OpenIDConnectAuthentication,
    [](GenericStruct& moduleConfig) {
	    ConfigItemDescriptor items[] = {
	        {
	            DurationMIN,
	            "jwks-refresh-delay",
	            "The maximum duration in minutes between two refreshes of the jwks cache.",
	            "15",
	        },
	        {
	            DurationMIN,
	            "well-known-refresh-delay",
	            "The maximum duration in minutes between two refreshes of the .well-known content, default is once a "
	            "day.",
	            "1440",
	        },
	        {
	            DurationMS,
	            "well-known-retry-delay",
	            "The duration between two connexion attempts when the server is unavailable.",
	            "500",
	        },

	        // Deprecated parameters.
	        {
	            String,
	            "authorization-server",
	            "The HTTPS URL of the OpenID Provider.\n"
	            "This parameter MUST be set.",
	            "",
	        },
	        {
	            String,
	            "public-key-type",
	            "The method of obtaining the public key. Possible values are:\n"
	            "'well-known': the jwks_uri will be downloaded from the .well-known of the authorization server\n"
	            "'file': the PEM key will be loaded from a server file.\n"
	            "If the value is 'file', 'public-key-location' MUST be set.",
	            "well-known",
	        },
	        {
	            String,
	            "public-key-location",
	            "File path to the public-key in PEM format.",
	            "",
	        },
	        {
	            String,
	            "realm",
	            "The realm to use for the OpenID Connect authentication.\n"
	            "This parameter MUST be set.",
	            "",
	        },
	        {
	            String,
	            "audience",
	            "The name of the service to expect in the audience claim.\n"
	            "This parameter MUST be set.",
	            "",
	        },
	        {
	            String,
	            "sip-id-claim",
	            "The name of the claim to inspect in the token to extract the user's SIP identity.\n"
	            "This parameter MUST be set.",
	            "",
	        },
	        {
	            StringList,
	            "scope",
	            "An optional list of whitespace separated scopes to be inserted as scope parameter for challenge "
	            "requests.",
	            "",
	        },
	        config_item_end,
	    };

	    moduleConfig.addChildrenValues(items);
	    moduleConfig.get<ConfigBoolean>("enabled")->setDefault("false");

	    const GenericEntry::DeprecationInfo info{"2026-07-22", "2.7.0",
	                                             "Use 'global::domains/domains-configuration' instead"};

	    for (const auto& name : {
	             "authorization-server",
	             "public-key-type",
	             "public-key-location",
	             "realm",
	             "audience",
	             "sip-id-claim",
	         }) {
		    auto* field = moduleConfig.get<ConfigString>(name);
		    field->setDeprecated(info);
	    }

	    auto* scopeField = moduleConfig.get<ConfigStringList>("scope");
	    scopeField->setDeprecated(info);
    });

auto getAuthHdr(const MsgSip& msg) {
	const auto* sip = msg.getSip();
	if (sip->sip_request->rq_method == sip_method_register) return sip->sip_authorization;
	return sip->sip_proxy_authorization;
}

} // namespace

ModuleAuthOpenIDConnect::ModuleAuthOpenIDConnect(Agent* ag, const ModuleInfoBase* moduleInfo)
    : Module(ag, moduleInfo) {}

void ModuleAuthOpenIDConnect::onLoad(const GenericStruct* mc) {
	const auto authzModule =
	    reinterpret_pointer_cast<ModuleAuthorization>(getAgent()->findModuleByRole("Authorization"));
	if (!authzModule || authzModule->getConfig()->get<ConfigBoolean>("enabled")->read() == false)
		throw BadConfiguration{"the AuthOpenIDConnect module requires the Authorization module to be enabled"};

	mSpacesStore = getAgent()->getSpacesStore();
	if (!mSpacesStore) {
		LOGE << "SpacesStore pointer is empty: this should not happen";
		throw BadConfiguration{"missing " + this->mLogPrefix + " configuration"};
	}

	mRefreshDelay = bearer::RefreshDelays{
	    .wellKnownRefreshDelay = mc->get<ConfigDuration<chrono::minutes>>("well-known-refresh-delay")->read(),
	    .jwksRefreshDelay = mc->get<ConfigDuration<chrono::minutes>>("jwks-refresh-delay")->read(),
	    .wellKnownRetryDelay = mc->get<ConfigDuration<chrono::milliseconds>>("well-known-retry-delay")->read(),
	};

	const auto domains = mSpacesStore->getDomains();
	updateBearerAuths(domains);

	mSpacesStore->addObserver(shared_from_this());
	authzModule->addAuthChallenger(shared_from_this());
}

shared_ptr<AuthStatus> ModuleAuthOpenIDConnect::challenge(sip_method_t method, const string& domain) const {
	const auto authenticator = getAuthScheme(domain);
	if (authenticator == nullptr) {
		return nullptr;
	}

	LOGD << "Making challenge for domain '" << domain << "'";
	const auto [status, challenger] = AuthChallenger::makeAuthStatusAndChallenger(method);
	authenticator->challenge(*status, &challenger);

	return status;
}

void ModuleAuthOpenIDConnect::onSpacesUpdated(const std::vector<std::string>& newDomains,
                                              const std::vector<std::string>& modifiedDomains,
                                              const std::vector<std::string>& removedDomains) noexcept {
	updateBearerAuths(newDomains);
	updateBearerAuths(modifiedDomains);

	for (const auto& domain : removedDomains) {
		mDomainAuthSchemes.erase(domain);
	}
}

unique_ptr<RequestSipEvent> ModuleAuthOpenIDConnect::onRequest(unique_ptr<RequestSipEvent>&& ev) {
	auto msg = ev->getMsgSip();
	bool registerMethod = msg->getSip()->sip_request->rq_method == sip_method_register;
	const auto domain = SipUri(msg->getSip()->sip_from->a_url).getHost();

	for (auto* authHdr = getAuthHdr(*msg); authHdr != nullptr; authHdr = authHdr->au_next) {
		if (strcmp(authHdr->au_scheme, "Bearer") == 0) {
			const auto bearer = getAuthScheme(domain);
			if (bearer == nullptr) {
				LOGD << "No Bearer auth scheme found for domain '" << domain << "': not for us";
				continue;
			}

			const auto result =
			    bearer->check(authHdr, [event = ev.get(), agent = getAgent(),
			                            &suspendedEvents = mSuspendedEvents](AuthScheme::ChallengeResult&& challenge) {
				    event->addChallengeResult(std::move(challenge));

				    // Was the event suspended? (Pending)
				    auto suspendedEv = suspendedEvents.find(event);
				    if (suspendedEv != suspendedEvents.end()) {
					    agent->injectRequest(std::move(suspendedEv->second));
					    suspendedEvents.erase(suspendedEv);
				    }
			    });

			const auto notForUs = (result == AuthScheme::State::Inapplicable);
			if (notForUs) {
				continue;
			}

			if (!registerMethod) {
				msg_header_remove(msg->getMsg(), nullptr, (msg_header_t*)authHdr);
			}

			if (result == AuthScheme::State::Pending) {
				ev->createIncomingTransaction();
				ev->reply(SIP_100_TRYING, SIPTAG_SERVER_STR(getAgent()->getServerString()), TAG_END());
				ev->suspendProcessing();
				mSuspendedEvents[ev.get()] = std::move(ev);
			}
			break; // expect only one bearer header of our realm
		}
	}

	return std::move(ev);
}

void ModuleAuthOpenIDConnect::updateBearerAuths(const std::vector<std::string>& domains) {
	for (const auto& domain : domains) {
		try {
			if (const auto bearerParams = mSpacesStore->getBearerParams(domain)) {
				mDomainAuthSchemes[domain] =
				    make_shared<bearer::BearerAuth>(getAgent()->getRoot(), bearerParams.value(), mRefreshDelay);
			}
		} catch (exception& e) {
			LOGE << "Failed to create BearerAuth for space " << domain << ": " << e.what();
		}
	}
}

std::shared_ptr<bearer::BearerAuth> ModuleAuthOpenIDConnect::getAuthScheme(const std::string& domain) const {
	const auto authSchemeIt = mDomainAuthSchemes.find(domain);
	if (authSchemeIt == mDomainAuthSchemes.end()) {
		return nullptr;
	}

	return authSchemeIt->second;
}

} // namespace flexisip