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

#pragma once

#include <memory>
#include <string>
#include <unordered_map>

#include <sofia-sip/auth_module.h>

#include "auth/auth-challenger.hh"
#include "auth/bearer-auth.hh"
#include "flexisip/module.hh"
#include "spaces-store/spaces-store.hh"

namespace flexisip {

/**
 * Class that owns the bearer authentication scheme.
 **/
class ModuleAuthOpenIDConnect : public Module,
                                public AuthChallenger,
                                public SpacesObserver,
                                public std::enable_shared_from_this<ModuleAuthOpenIDConnect> {
	friend std::shared_ptr<Module> ModuleInfo<ModuleAuthOpenIDConnect>::create(Agent*);

public:
	void onLoad(const GenericStruct* mc) override;

	std::shared_ptr<AuthStatus> challenge(sip_method_t method, const std::string& domain) const override;
	void onSpacesUpdated(const std::vector<std::string>& newDomains,
	                     const std::vector<std::string>& modifiedDomains,
	                     const std::vector<std::string>& removedDomains) noexcept override;

private:
	ModuleAuthOpenIDConnect(Agent* ag, const ModuleInfoBase* moduleInfo);

	std::unique_ptr<RequestSipEvent> onRequest(std::unique_ptr<RequestSipEvent>&& ev) override;

	void updateBearerAuths(const std::vector<std::string>& domains);

	std::shared_ptr<bearer::BearerAuth> getAuthScheme(const std::string& domain) const;

	bearer::RefreshDelays mRefreshDelay{};
	std::unordered_map<RequestSipEvent*, std::unique_ptr<RequestSipEvent>> mSuspendedEvents;
	// Association: domain name --> Bearer.
	std::unordered_map<std::string, std::shared_ptr<bearer::BearerAuth>> mDomainAuthSchemes{};
	std::shared_ptr<SpacesStore> mSpacesStore{};
};

} // namespace flexisip