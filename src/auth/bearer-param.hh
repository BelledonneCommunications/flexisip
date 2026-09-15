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

#include <list>

#include "auth/pub-key-type.hh"
#include "flexisip/utils/http-url.hh"

namespace flexisip::bearer {

struct Params {
	bool operator==(const Params&) const = default;

	HttpUrl issuer;
	std::string realm;
	std::string audience;
	std::list<std::string> scope;
	std::string idClaimer;
	PubKeyType keyType = PubKeyType::wellKnown;
	std::string key;
};

struct RefreshDelays {
	std::chrono::milliseconds wellKnownRefreshDelay;
	std::chrono::milliseconds jwksRefreshDelay;
	std::chrono::milliseconds wellKnownRetryDelay;
};

} // namespace flexisip::bearer