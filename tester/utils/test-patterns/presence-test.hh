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

#include <fstream>
#include <memory>

#include "flexisip/configmanager.hh"

#include "presence/presence-server.hh"
#include "registrardb-test.hh"
#include "utils/tmp-dir.hh"

namespace flexisip::tester {

class PresenceTest : public RegistrarDbTest<DbImplementation::Internal> {
public:
	PresenceTest() noexcept : RegistrarDbTest<DbImplementation::Internal>(false) {}

	~PresenceTest() override = default;

	void onTestInit() override {
		mPresence->_init();
		mPresence->_run();
	};

	const SipUri& getPresenceUri() const {
		if (!mPresence) throw std::runtime_error{"unable to provide presence server uri: server not instantiated yet"};
		return mPresence->getServerUri();
	}

protected:
	void onAgentConfiguration(ConfigManager& cfg) override {
		RegistrarDbTest::onAgentConfiguration(cfg);

		const auto authDbPath = mTmpDir.path() / "auth.db";
		std::ofstream{authDbPath} << R"(version:1

test@127.0.0.1 clrtxt:Lcq5DzJQpUoqPkf4 ;
subscriber@127.0.0.1 clrtxt:YKNKdW6rS9sET6G7 ;

)";

		auto* authConf = cfg.getRoot()->get<GenericStruct>("module::Authentication");
		authConf->get<ConfigBoolean>("enabled")->set("true");
		authConf->get<ConfigStringList>("auth-domains")->set("127.0.0.1");
		authConf->get<ConfigString>("db-implementation")->set("file");
		authConf->get<ConfigString>("file-path")->set(authDbPath);

		auto* presenceConf = cfg.getRoot()->get<GenericStruct>("presence-server");
		presenceConf->get<ConfigStringList>("transports")->set("sip:127.0.0.1:0;transport=tcp");
		presenceConf->get<ConfigBoolean>("long-term-enabled")->set("true");
	}

	void onAgentConfigured() override {
		RegistrarDbTest::onAgentConfigured();
		mPresence = std::make_shared<PresenceServer>(mRoot, mConfigManager);
		mPresence->enableLongTermPresence(mAuthDb, mRegistrarDb);
	}

	// Protected attributes
	TmpDir mTmpDir{"publish-presence"};
	std::shared_ptr<PresenceServer> mPresence{nullptr};
};

} // namespace flexisip::tester