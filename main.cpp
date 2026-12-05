/*
PingAmplifier for SA:MP client
by urShadow
2016
*/

#include <cstring>
#include <string>

#include "lib/urmem.hpp"

using namespace std;
using m = urmem;

// Every supported samp.dll is identified by its PE entry point RVA.
// All other values are RVAs (offsets from the samp.dll base).
struct SampVersion
{
	const char *name;
	DWORD entry_point;
	DWORD add_client_message; // CChatWindow::AddClientMessage
	DWORD add_cmd_proc;       // CCmdWindow::AddCmdProc
	DWORD write_bits_call;    // call BitStream::WriteBits for the echoed ping time in ID_CONNECTED_PONG
};

static const SampVersion kSampVersions[] = {
	{ "0.3.7-R1",   0x31DF13, 0x645A0, 0x65AD0, 0x3E555 },
	{ "0.3.7-R2",   0x3195DD, 0x64670, 0x65BA0, 0x3E635 },
	{ "0.3.7-R3",   0x0CC490, 0x679F0, 0x69000, 0x41905 },
	{ "0.3.7-R3-1", 0x0CC4D0, 0x679F0, 0x69000, 0x41905 },
	{ "0.3.7-R4",   0x0CBCB0, 0x68130, 0x69730, 0x41FF5 },
	{ "0.3.7-R5",   0x0CBC90, 0x68170, 0x69770, 0x42045 },
	{ "0.3.DL",     0x0FDB60, 0x67BE0, 0x691B0, 0x41B05 },
};

// Byte patterns expected at each address; checked before hooking so a
// mismatched table entry never patches the wrong code.
static const char kSigAddClientMessage[] = "\x56\x8B\x74\x24\x0C\x8B\xC6\x57\x8B\xF9";
static const char kMaskAddClientMessage[] = "xxxxxxxxxx";
static const char kSigAddCmdProc[] = "\x57\x8B\xB9\x00\x00\x00\x00\x81\xFF";
static const char kMaskAddCmdProc[] = "xxx????xx";
static const char kSigWriteBitsCall[] = "\xE8\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x8B\xF8\x89\x7C\x24\x20";
static const char kMaskWriteBitsCall[] = "x????x????xxxxxx";

class PingAmplifier
{
public:

	static bool Init(HMODULE self)
	{
		initConfigPath(self);

		if (auto addr = reinterpret_cast<m::address_t>(GetProcAddress(GetModuleHandleA("User32.dll"), "TranslateMessage")))
		{
			_hook_translate_message = make_shared<m::hook>(addr, m::get_func_addr(&HOOK_TranslateMessage));

			return true;
		}

		return false;
	}

private:

	static BOOL WINAPI HOOK_TranslateMessage(const void *lpMsg)
	{
		_hook_translate_message->disable();

		auto result = m::call_function<m::calling_convention::stdcall, BOOL>(
			_hook_translate_message->get_original_addr(),
			lpMsg);

		if (auto module = reinterpret_cast<m::address_t>(GetModuleHandleA("samp.dll")))
		{
			installHooks(module);

			return result;
		}

		_hook_translate_message->enable();

		return result;
	}

	static void installHooks(m::address_t module)
	{
		loadConfig();

		const SampVersion *version = detectVersion(module);

		if (version)
		{
			const m::address_t
				addr_add_client_message = module + version->add_client_message,
				addr_add_cmd_proc = module + version->add_cmd_proc,
				addr_write_bits_call = module + version->write_bits_call;

			if (matches(addr_add_client_message, kSigAddClientMessage, kMaskAddClientMessage) &&
				matches(addr_add_cmd_proc, kSigAddCmdProc, kMaskAddCmdProc) &&
				matches(addr_write_bits_call, kSigWriteBitsCall, kMaskWriteBitsCall))
			{
				_hook_cchatwindow__add_client_message = make_shared<m::hook>(
					addr_add_client_message,
					m::get_func_addr(&HOOK_CChatWindow__AddClientMessage));

				_hook_ccmdwindow__add_cmd_proc = make_shared<m::hook>(
					addr_add_cmd_proc,
					m::get_func_addr(&HOOK_CCmdWindow__AddCmdProc));

				_hook_bitstream__write_bits = make_shared<m::hook>(
					addr_write_bits_call,
					m::get_func_addr(&HOOK_BitStream__WriteBits),
					m::hook::type::call);

				return;
			}

			_pending_warning = string("[PingAmplifier] samp.dll ") + version->name +
				" does not match the expected code. PingAmplifier is disabled.";
		}
		else
		{
			_pending_warning = "[PingAmplifier] Unsupported samp.dll version. PingAmplifier is disabled.";
		}

		// Hook only the chat so the warning can be shown; the ping and the
		// command hooks stay off. The chat function is identical in every
		// known version, so it is located by its pattern here.
		m::sig_scanner scanner;
		m::address_t addr_add_client_message{};

		if (scanner.init(module) &&
			scanner.find(kSigAddClientMessage, kMaskAddClientMessage, addr_add_client_message))
		{
			_hook_cchatwindow__add_client_message = make_shared<m::hook>(
				addr_add_client_message,
				m::get_func_addr(&HOOK_CChatWindow__AddClientMessage));
		}
	}

	static const SampVersion *detectVersion(m::address_t module)
	{
		auto dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(module);
		if (dos->e_magic != IMAGE_DOS_SIGNATURE)
			return nullptr;

		auto nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(module + dos->e_lfanew);
		if (nt->Signature != IMAGE_NT_SIGNATURE)
			return nullptr;

		for (const auto &version : kSampVersions)
		{
			if (version.entry_point == nt->OptionalHeader.AddressOfEntryPoint)
				return &version;
		}

		return nullptr;
	}

	static bool matches(m::address_t addr, const char *pattern, const char *mask)
	{
		auto bytes = reinterpret_cast<const unsigned char *>(addr);

		for (size_t i = 0; mask[i]; ++i)
		{
			if (mask[i] == 'x' && bytes[i] != static_cast<unsigned char>(pattern[i]))
				return false;
		}

		return true;
	}

	static void __thiscall HOOK_CCmdWindow__AddCmdProc(void *_this, const char *szCmdName, void *cmdHandler)
	{
		_hook_ccmdwindow__add_cmd_proc->disable();

		m::call_function<m::calling_convention::thiscall>(
			_hook_ccmdwindow__add_cmd_proc->get_original_addr(),
			_this, "setampl", reinterpret_cast<void *>(cmd_setampl));

		return m::call_function<m::calling_convention::thiscall>(
			_hook_ccmdwindow__add_cmd_proc->get_original_addr(),
			_this, szCmdName, cmdHandler);
	}

	static void __thiscall HOOK_CChatWindow__AddClientMessage(void *_this, DWORD dwColor, char *szStr)
	{
		_hook_cchatwindow__add_client_message->disable();

		_cchatwindow = _this;

		addClientMessage(dwColor, szStr);

		if (!_pending_warning.empty())
		{
			addClientMessage(0xD3D8DB00, _pending_warning.c_str());
			_pending_warning.clear();
		}
	}

	static void __thiscall HOOK_BitStream__WriteBits(void *_this, const unsigned char *input,
		int numberOfBitsToWrite, const bool rightAlignedBits)
	{
		m::hook::raii scope(*_hook_bitstream__write_bits);

		unsigned int temp = 0;
		if (input && numberOfBitsToWrite == 32)
		{
			temp = *reinterpret_cast<const unsigned int*>(input) - _amplification;
			input = reinterpret_cast<const unsigned char*>(&temp);
		}

		return m::call_function<m::calling_convention::thiscall>(
			_hook_bitstream__write_bits->get_original_addr(),
			_this, input, numberOfBitsToWrite, rightAlignedBits);
	}

	static void cmd_setampl(const char *param)
	{
		if (!param || !*param)
		{
			addClientMessage(0xD3D8DB00, "Usage: /setampl [value]");
			return;
		}
		try
		{
			_amplification = stoi(param);

			string message = "[PingAmplifier] Amplification set to " + to_string(_amplification);
			if (!saveConfig())
				message += " (could not save " + _config_path + ")";

			addClientMessage(0xD3D8DB00, message.c_str());
		}
		catch (const std::exception &e)
		{
			addClientMessage(0xD3D8DB00, e.what());
		}
	}

	// The settings live in an INI file next to the .asi, with the same name:
	// PingAmplifier.asi -> PingAmplifier.ini
	//
	//   [PingAmplifier]
	//   Amplification=0
	static void initConfigPath(HMODULE self)
	{
		char path[MAX_PATH]{};
		DWORD length = GetModuleFileNameA(self, path, MAX_PATH);
		if (length == 0 || length >= MAX_PATH)
			return;

		_config_path.assign(path, length);

		size_t slash = _config_path.find_last_of("\\/");
		size_t dot = _config_path.find_last_of('.');
		if (dot != string::npos && (slash == string::npos || dot > slash))
			_config_path.erase(dot);

		_config_path += ".ini";
	}

	static void loadConfig()
	{
		if (_config_path.empty())
			return;

		char value[32]{};
		GetPrivateProfileStringA(kConfigSection, kConfigKey, "", value, sizeof(value), _config_path.c_str());

		try
		{
			if (*value)
			{
				_amplification = stoi(value);
				return;
			}
		}
		catch (const std::exception &)
		{
		}

		// Missing file, missing key or a bad value: write the current value
		// so the file exists and can be edited by hand.
		saveConfig();
	}

	static bool saveConfig()
	{
		if (_config_path.empty())
			return false;

		return WritePrivateProfileStringA(kConfigSection, kConfigKey,
			to_string(_amplification).c_str(), _config_path.c_str()) != FALSE;
	}

	static void addClientMessage(DWORD dwColor, const char *szStr)
	{
		if (_cchatwindow)
			m::call_function<m::calling_convention::thiscall>(
				_hook_cchatwindow__add_client_message->get_original_addr(),
				_cchatwindow,
				dwColor,
				szStr);
	}

	static std::shared_ptr<m::hook>
		_hook_translate_message,
		_hook_ccmdwindow__add_cmd_proc,
		_hook_cchatwindow__add_client_message,
		_hook_bitstream__write_bits;

	static void *_cchatwindow;
	static int _amplification;
	static string _pending_warning;
	static string _config_path;

	static constexpr const char *kConfigSection = "PingAmplifier";
	static constexpr const char *kConfigKey = "Amplification";
};

shared_ptr<m::hook>
PingAmplifier::_hook_translate_message,
PingAmplifier::_hook_ccmdwindow__add_cmd_proc,
PingAmplifier::_hook_cchatwindow__add_client_message,
PingAmplifier::_hook_bitstream__write_bits;

void *PingAmplifier::_cchatwindow{};
int PingAmplifier::_amplification{};
string PingAmplifier::_pending_warning;
string PingAmplifier::_config_path;

BOOL APIENTRY DllMain(HMODULE hModule, DWORD dwReasonForCall, LPVOID lpReserved)
{
	if (dwReasonForCall == DLL_PROCESS_ATTACH)
		return PingAmplifier::Init(hModule);

	return TRUE;
}