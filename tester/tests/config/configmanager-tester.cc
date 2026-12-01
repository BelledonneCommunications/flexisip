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

#include "flexisip/configmanager.hh"

#include <fstream>

#include "exceptions/bad-configuration.hh"
#include "exceptions/configparsing-exception.hh"
#include "flexisip/module.hh"
#include "utils/bc-utils.hh"
#include "utils/temp-file.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"
#include "utils/tmp-dir.hh"

using namespace std;
using namespace std::chrono_literals;

namespace flexisip::tester {

namespace {
void configDuration() {
	/*
	 * CASE : ConfigDuration<chrono::milliseconds> test without unit.
	 */
	ConfigDuration<chrono::milliseconds> durationMS("test", "doc", "1234ms", 1);
	durationMS.set("42");
	BC_ASSERT_TRUE(durationMS.read() == 42ms);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::seconds> test without unit.
	 */
	ConfigDuration<chrono::seconds> durationS("test", "doc", "1234s", 1);
	durationS.set("42");
	BC_ASSERT_TRUE(durationS.read() == 42s);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::minutes> test without unit.
	 */
	ConfigDuration<chrono::minutes> durationMIN("test", "doc", "1234min", 1);
	durationMIN.set("42");
	BC_ASSERT_TRUE(durationMIN.read() == 42min);
	/*-------------------------------*/

	/*
	 * CASE : specified value has too high precision for this parameter (precision(ms) > precision(s)).
	 */
	ConfigDuration<chrono::seconds> durationS_ms("test", "doc", "1234s", 1);
	durationS_ms.set("42ms");
	BC_ASSERT_THROWN(durationS_ms.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : specified value has too high precision for this parameter (precision(ms) > precision(min)).
	 */
	ConfigDuration<chrono::minutes> durationMIN_ms("test", "doc", "1234min", 1);
	durationMIN_ms.set("42ms");
	BC_ASSERT_THROWN(durationMIN_ms.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : specified value has too high precision for this parameter (precision(s) > precision(min)).
	 */
	ConfigDuration<chrono::minutes> durationMIN_s("test", "doc", "1234min", 1);
	durationMIN_s.set("42s");
	BC_ASSERT_THROWN(durationMIN_s.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with "ms" unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_ms("test", "doc", "1234ms", 1);
	duration_unit_ms.set("42ms");
	BC_ASSERT_TRUE(duration_unit_ms.read() == 42ms);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with "s" unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_s("test", "doc", "1234s", 1);
	duration_unit_s.set("42s");
	BC_ASSERT_TRUE(duration_unit_s.read() == 42s);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with "min" unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_min("test", "doc", "1234min", 1);
	duration_unit_min.set("42min");
	BC_ASSERT_TRUE(duration_unit_min.read() == 42min);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with "h" unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_h("test", "doc", "1234h", 1);
	duration_unit_h.set("42h");
	BC_ASSERT_TRUE(duration_unit_h.read() == 42h);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with "d" unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_d("test", "doc", "1234d", 1);
	duration_unit_d.set("42d");
	BC_ASSERT_TRUE(duration_unit_d.read() == 42 * 24h);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with "m" unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_m("test", "doc", "1234m", 1);
	duration_unit_m.set("42m");
	BC_ASSERT_TRUE(duration_unit_m.read() == 42 * (30.436875 * 24h));
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with "y" unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_y("test", "doc", "1234y", 1);
	duration_unit_y.set("42y");
	BC_ASSERT_TRUE(duration_unit_y.read() == 42 * (365.2425 * 24h));
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with an unknown unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unknown_unit("test", "doc", "1234uu", 1);
	duration_unknown_unit.set("42uu");
	BC_ASSERT_THROWN(duration_unknown_unit.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with the unit set before the value.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_before_value("test", "doc", "ms1234", 1);
	duration_unit_before_value.set("ms42");
	BC_ASSERT_THROWN(duration_unit_before_value.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with only the unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_unit_only("test", "doc", "ms", 1);
	duration_unit_only.set("ms");
	BC_ASSERT_THROWN(duration_unit_only.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with only text.
	 */
	ConfigDuration<chrono::milliseconds> duration_text_only("test", "doc", "text", 1);
	duration_text_only.set("text");
	BC_ASSERT_THROWN(duration_text_only.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with multiple values and units.
	 */
	ConfigDuration<chrono::milliseconds> duration_multiple_values_and_units("test", "doc", "1234s1234ms", 1);
	duration_multiple_values_and_units.set("42s42ms");
	BC_ASSERT_THROWN(duration_multiple_values_and_units.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with value set as a floating point value.
	 */
	ConfigDuration<chrono::milliseconds> duration_float("test", "doc", "1234.5", 1);
	duration_float.set("42.0");
	BC_ASSERT_THROWN(duration_float.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with value set as a floating point value plus a unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_float_and_unit("test", "doc", "1234.5ms", 1);
	duration_float_and_unit.set("42.0ms");
	BC_ASSERT_THROWN(duration_float_and_unit.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with a value which contains other data in the string value.
	 */
	ConfigDuration<chrono::milliseconds> duration_text_before("test", "doc", "1234.5ms", 1);
	duration_text_before.set("text 42d");
	BC_ASSERT_THROWN(duration_text_before.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : ConfigDuration<chrono::milliseconds> with a value which contains other data in the string value.
	 */
	ConfigDuration<chrono::milliseconds> duration_text_after("test", "doc", "1234.5ms", 1);
	duration_text_after.set("42d text");
	BC_ASSERT_THROWN(duration_text_after.read(), std::runtime_error);
	/*-------------------------------*/

	/*
	 * CASE : string parameter with a space character between the value and the unit.
	 */
	ConfigDuration<chrono::milliseconds> duration_space_between("test", "doc", "1234 ms", 1);
	duration_space_between.set("42 ms");
	BC_ASSERT_THROWN(duration_space_between.read(), std::runtime_error);
	/*-------------------------------*/
}

void configIntRange() {
	// Test value is set to a fixed value.
	const int expected = 12345;
	ConfigIntRange fixedValue{"stub-name", "stub-help", to_string(expected), 1};
	BC_ASSERT(fixedValue.readMin() == expected);

	// Test value is set to a range of values.
	const int min = 1024;
	const int max = 65535;
	ConfigIntRange rangeOfValues{"stub-name", "stub-help", to_string(min) + "-" + to_string(max), 1};
	BC_ASSERT(rangeOfValues.readMin() == min);
	BC_ASSERT(rangeOfValues.readMax() == max);

	// Test value is set to an invalid value: not convertible to int.
	ConfigIntRange notConvertible{"stub-name", "stub-help", "unexpected", 1};
	BC_ASSERT_THROWN(notConvertible.readMin(), invalid_argument);

	// Test value is set to an invalid value: out of range for integers.
	ConfigIntRange outOfRange{"stub-name", "stub-help", "2147483648", 1}; // int numerical limit + 1
	BC_ASSERT_THROWN(outOfRange.readMin(), out_of_range);
}

void redundantKey() {
	const TmpDir dir{__func__};
	const auto configFilePath = dir.path() / "redundant-key.conf";
	ofstream{configFilePath} << "[module::Registrar]\n"
	                         << "reg-domains=localhost\n"
	                         << "reg-domains=toto.com";

	ConfigManager cfg{};
	BC_ASSERT_THROWN(cfg.load(configFilePath), ConfigParsingException);
}

void confValueListener() {
	class TestConfigListener : public ConfigValueListener {
	public:
		bool doOnConfigStateChanged(const ConfigValue&, ConfigState) override {
			mCalled = true;
			return true;
		}
		bool mCalled{false};
	};

	ConfigManager cfg{};
	auto* mdnsStruct = cfg.getRoot()->get<GenericStruct>("mdns-register");
	auto* confValue = mdnsStruct->get<ConfigValue>("enabled");

	// Nothing happen if no listener is registered
	{
		auto success = confValue->onConfigStateChanged(*confValue, ConfigState::Changed);
		BC_ASSERT_CPP_EQUAL(success, false);
	}

	// Add a listener to the struct, check that this listener is called
	TestConfigListener mdnsListener{};
	{
		mdnsStruct->setConfigListener(&mdnsListener);
		auto success = confValue->onConfigStateChanged(*confValue, ConfigState::Changed);
		BC_ASSERT_CPP_EQUAL(success, true);
		BC_ASSERT_CPP_EQUAL(mdnsListener.mCalled, true);
	}
	// reset listener value
	mdnsListener.mCalled = false;

	// Add a second listener to the value, check that this second listener is the one called
	TestConfigListener valueListener{};
	{
		confValue->setConfigListener(&valueListener);
		auto success = confValue->onConfigStateChanged(*confValue, ConfigState::Changed);
		BC_ASSERT_CPP_EQUAL(success, true);
		BC_ASSERT_CPP_EQUAL(valueListener.mCalled, true);
		BC_ASSERT_CPP_EQUAL(mdnsListener.mCalled, false);
	}
	// reset listener values
	mdnsListener.mCalled = false;
	valueListener.mCalled = false;

	// Change another value, check that the struct listener is the one called
	{
		auto anotherConfValue = mdnsStruct->get<ConfigValue>("mdns-priority");
		auto success = anotherConfValue->onConfigStateChanged(*confValue, ConfigState::Changed);
		BC_ASSERT_CPP_EQUAL(success, true);
		BC_ASSERT_CPP_EQUAL(valueListener.mCalled, false);
		BC_ASSERT_CPP_EQUAL(mdnsListener.mCalled, true);
	}

	// reset ConfigManager changes
	confValue->setConfigListener(nullptr);
	mdnsStruct->setConfigListener(nullptr);
	dynamic_cast<RootConfigStruct*>(cfg.getEditableRoot())->setCommittedChange(true);
}

// Check that an inactive section in configuration file is properly detected.
void detectInactiveSection() {
	constexpr auto section = "module::Router";

	class DummyRouter : public Module {
		friend std::shared_ptr<Module> ModuleInfo<DummyRouter>::create(Agent*);

	public:
		std::unique_ptr<RequestSipEvent> onRequest(std::unique_ptr<RequestSipEvent>&& ev) override {
			return std::move(ev);
		}
		std::unique_ptr<ResponseSipEvent> onResponse(std::unique_ptr<ResponseSipEvent>&& ev) override {
			return std::move(ev);
		}

	private:
		using Module::Module;
	};
	ModuleInfo<DummyRouter> dummyRouterInfo{
	    "DummyRouter",           "",       {""}, ModuleInfoBase::ModuleOid::Plugin, [](GenericStruct&) {},
	    ModuleClass::Production, "Router",
	};

	TempFile cfgFile("["s + section + "]\n");
	ConfigManager cfg{};
	FileConfigReader reader{cfg.getEditableRoot()};
	reader.read(cfgFile.getFilename());

	// Ensure parameter has a known parser.
	BC_ASSERT_CPP_EQUAL(reader.containsUnreadItems(), false);
	BC_ASSERT_CPP_EQUAL(reader.containsInactiveModuleSections(), true);
}

void invalidChildNameNotAdded() {
	ConfigManager cfg{};
	GenericStruct* cr = cfg.getEditableRoot();
	auto section = make_unique<GenericStruct>("section-name", "Section", ModuleInfoBase::SanityChecker);
	auto* sectionStruct = cr->addChild(std::move(section));
	ConfigItemDescriptor validItem[] = {
	    {
	        Integer,
	        "valid-parameter-42",
	        "Valid parameter.",
	        "42",
	    },
	    config_item_end,
	};
	sectionStruct->addChildrenValues(validItem);
	ConfigItemDescriptor invalidItem[] = {
	    {
	        Integer,
	        "invalid.name",
	        "Invalid name with '.'.",
	        "0",
	    },
	    config_item_end,
	};
	BC_ASSERT_THROWN(sectionStruct->addChildrenValues(invalidItem), BadConfiguration);
}

TestSuite _("ConfigManager",
            {
                CLASSY_TEST(configDuration),
                CLASSY_TEST(configIntRange),
                CLASSY_TEST(redundantKey),
                CLASSY_TEST(confValueListener),
                CLASSY_TEST(detectInactiveSection),
                CLASSY_TEST(invalidChildNameNotAdded),
            },
            SuiteDuration::Short);
} // namespace
} // namespace flexisip::tester
