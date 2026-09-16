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
#include <optional>
#include <string>

#include "auth/pub-key-type.hh"
#include "flexisip/utils/http-url.hh"

namespace flexisip::flexiapi {

struct BearerConfig {
	std::string realm{};
	HttpUrl authorization_server{};
	std::string audience{};
	std::string sip_id_claim{};
	std::optional<bearer::PubKeyType> public_key_type{bearer::PubKeyType::wellKnown};
	std::optional<std::filesystem::path> public_key_location{std::nullopt};
};

} // namespace flexisip::flexiapi
