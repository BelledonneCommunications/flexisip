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

#include "flexisip/sofia-wrapper/msg-sip.hh"
namespace flexisip {

class IncomingAgent {
public:
	IncomingAgent() = default;
	IncomingAgent(const IncomingAgent&) = delete;
	virtual ~IncomingAgent() = default;

	virtual void
	send(const std::shared_ptr<MsgSip>& msg, url_string_t const* u, tag_type_t tag, tag_value_t value, ...) = 0;
	virtual void reply(
	    const std::shared_ptr<MsgSip>& msg, int status, char const* phrase, tag_type_t tag, tag_value_t value, ...) = 0;
	virtual std::weak_ptr<Agent> getAgent() noexcept = 0;
};

} // namespace flexisip