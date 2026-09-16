/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2026 Belledonne Communications SARL, All rights reserved.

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

#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "accounts/accounts-store.hh"
#include "auth/bearer-auth.hh"
#include "flexiapi/flexi-stats.hh"
#include "flexiapi/flexiapi.hh"
#include "flexiapi/schemas/space/space.hh"
#include "flexisip/configmanager.hh"
#include "flexisip/sofia-wrapper/su-root.hh"
#include "spaces/spaces-data-manager.hh"
#include "utils/observable.hh"

namespace flexisip {

struct FlexiApiConfig {
	HttpUrl url;
	std::string apiKey;
	std::optional<std::chrono::milliseconds> criticalTimeout;
	std::chrono::milliseconds accountsCacheTimeout;
	std::chrono::milliseconds unknownAccountsCacheTimeout;
};

/**
 * @brief Be notified when the spaces are updated.
 */
class SpacesObserver {
public:
	virtual ~SpacesObserver() = default;

	virtual void onSpacesUpdated(const std::vector<std::string>& newDomains,
	                             const std::vector<std::string>& modifiedDomains,
	                             const std::vector<std::string>& removedDomains) noexcept = 0;
};

class SpacesStore : public Observable<SpacesObserver> {
public:
	struct Space {
		Space() = default;
		explicit Space(const std::string& name,
		               const std::string& domain,
		               const std::optional<bearer::Params>& bearerParams = {})
		    : name(name), domain(domain), bearerParams(bearerParams) {}
		Space(const std::string& name,
		      const std::string& domain,
		      const std::shared_ptr<flexiapi::FlexiApi>& flexiApiClient,
		      const std::shared_ptr<flexiapi::FlexiStats>& flexiStatsClient,
		      const std::optional<AccountsStore>&& accountsStore,
		      const std::optional<bearer::Params>& bearerParams = {})
		    : name(name), domain(domain), bearerParams(bearerParams), flexiApiClient(flexiApiClient),
		      flexiStatsClient(flexiStatsClient), accountsStore(std::move(accountsStore)) {}

		std::string name{};
		std::string domain{};
		std::optional<bearer::Params> bearerParams{};
		std::shared_ptr<flexiapi::FlexiApi> flexiApiClient{};
		std::shared_ptr<flexiapi::FlexiStats> flexiStatsClient{};
		std::optional<AccountsStore> accountsStore{};
	};

	static constexpr std::string_view mLogPrefix{"SpacesStore"};

	static std::shared_ptr<SpacesStore> make(const std::shared_ptr<sofiasip::SuRoot>& root,
	                                         const std::shared_ptr<ConfigManager>& cfg,
	                                         const std::shared_ptr<Http2Client>& flexiApiClient);

	std::optional<std::reference_wrapper<AccountsStore>> getAccountsStore(const std::string& domain);
	std::weak_ptr<flexiapi::FlexiApi> getFlexiApiClient(const std::string& domain);
	std::weak_ptr<flexiapi::FlexiStats> getFlexiStatsClient(const std::string& domain);

	std::shared_ptr<Http2Client> getGlobalFlexiApiClient() const {
		return mGlobalFlexiApiClient;
	}

	bool hasDomain(const std::string& domain) const;

	bool isReady() const {
		return !mSpaces.empty();
	}

	std::vector<std::string> getDomains() const;
	std::optional<bearer::Params> getBearerParams(const std::string& domain) const;

private:
	SpacesStore(const std::shared_ptr<sofiasip::SuRoot>& root) : mRoot(root) {}

	void onSpacesChanged(const std::vector<flexiapi::Space>& spaces);
	void createSpace(const flexiapi::Space& space);

	// Association: domain name --> Space.
	std::unordered_map<std::string, Space> mSpaces{};
	std::unique_ptr<ISpacesDataManager> mSpacesDataManager{};
	std::optional<FlexiApiConfig> mFlexiApiConfig{};
	std::shared_ptr<sofiasip::SuRoot> mRoot;
	std::shared_ptr<Http2Client> mGlobalFlexiApiClient{};
};

} // namespace flexisip