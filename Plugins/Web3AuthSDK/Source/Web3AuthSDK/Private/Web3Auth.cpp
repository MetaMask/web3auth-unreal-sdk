#include "Web3Auth.h"

#include "Web3AuthAnalytics.h"
#include "Web3AuthError.h"
#include "Misc/Guid.h"

#if PLATFORM_IOS
#include "IOS/ObjC/WebAuthenticate.h"
#endif

#if PLATFORM_ANDROID || PLATFORM_IOS
UWeb3Auth* thiz_instance = nullptr;
#endif

namespace
{
	const int32 DefaultSessionTimeSeconds = 30 * 86400;
	const TCHAR* LoginSourceUnreal = TEXT("web3auth-unreal");

	struct FServiceUrls
	{
		FString Sdk;
		FString Wallet;
		FString Dashboard;
		FString Citadel;
		FString Storage;
		FString Socket;
		FString Signer;
	};

	FServiceUrls UrlsFor(FBuildEnv BuildEnv)
	{
		FServiceUrls Urls;
		if (BuildEnv == FBuildEnv::TESTING)
		{
			Urls.Sdk = TEXT("https://develop-auth.web3auth.io");
			Urls.Wallet = TEXT("https://develop-wallet.web3auth.io");
			Urls.Dashboard = TEXT("https://develop-account.web3auth.io/wallet/account");
			Urls.Citadel = TEXT("https://api-develop.web3auth.io/citadel-service");
			Urls.Storage = TEXT("https://api-develop.web3auth.io/session-service");
			Urls.Socket = TEXT("https://develop-session.web3auth.io");
			Urls.Signer = TEXT("https://api-develop.web3auth.io/signer-service");
			return Urls;
		}

		const bool bStaging = BuildEnv == FBuildEnv::STAGING;
		Urls.Sdk = bStaging ? TEXT("https://staging-auth.web3auth.io/v12") : TEXT("https://auth.web3auth.io/v12");
		Urls.Wallet = bStaging ? TEXT("https://staging-wallet.web3auth.io/v7") : TEXT("https://wallet.web3auth.io/v7");
		Urls.Dashboard = bStaging
			? TEXT("https://staging-account.web3auth.io/v12/wallet/account")
			: TEXT("https://account.web3auth.io/v12/wallet/account");
		Urls.Citadel = TEXT("https://api.web3auth.io/citadel-service");
		Urls.Storage = TEXT("https://api.web3auth.io/session-service");
		Urls.Socket = TEXT("https://session.web3auth.io");
		Urls.Signer = TEXT("https://api.web3auth.io/signer-service");
		return Urls;
	}

	FString SerializeJson(const TSharedRef<FJsonObject>& Object)
	{
		FString Out;
		const TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&Out);
		FJsonSerializer::Serialize(Object, Writer);
		return Out;
	}

	// Citadel rejects non-RFC 4122 ids ("recordid must be a UUID"); FGuid strings lack the version/variant bits.
	FString GenerateRecordId()
	{
		const FGuid Guid = FGuid::NewGuid();
		uint8 B[16];
		FMemory::Memcpy(B, &Guid, sizeof(B));
		B[6] = (B[6] & 0x0F) | 0x40;
		B[8] = (B[8] & 0x3F) | 0x80;
		return FString::Printf(
			TEXT("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x"),
			B[0], B[1], B[2], B[3], B[4], B[5], B[6], B[7],
			B[8], B[9], B[10], B[11], B[12], B[13], B[14], B[15]);
	}

	FString ToBase64Url(const FString& Json)
	{
		const FTCHARToUTF8 Utf8(*Json);
		FString Encoded = FBase64::Encode(reinterpret_cast<const uint8*>(Utf8.Get()), Utf8.Length());
		Encoded.ReplaceInline(TEXT("+"), TEXT("-"));
		Encoded.ReplaceInline(TEXT("/"), TEXT("_"));
		Encoded.ReplaceInline(TEXT("="), TEXT(""));
		return Encoded;
	}

	FString AuthConnectionToString(FAuthConnection Connection)
	{
		switch (Connection)
		{
		case FAuthConnection::GOOGLE: return TEXT("google");
		case FAuthConnection::FACEBOOK: return TEXT("facebook");
		case FAuthConnection::REDDIT: return TEXT("reddit");
		case FAuthConnection::DISCORD: return TEXT("discord");
		case FAuthConnection::TWITCH: return TEXT("twitch");
		case FAuthConnection::APPLE: return TEXT("apple");
		case FAuthConnection::LINE: return TEXT("line");
		case FAuthConnection::GITHUB: return TEXT("github");
		case FAuthConnection::KAKAO: return TEXT("kakao");
		case FAuthConnection::LINKEDIN: return TEXT("linkedin");
		case FAuthConnection::TWITTER: return TEXT("twitter");
		case FAuthConnection::WEIBO: return TEXT("weibo");
		case FAuthConnection::WECHAT: return TEXT("wechat");
		case FAuthConnection::EMAIL_PASSWORDLESS: return TEXT("email_passwordless");
		case FAuthConnection::EMAIL_PASSWORD: return TEXT("email_password");
		case FAuthConnection::CUSTOM: return TEXT("custom");
		case FAuthConnection::SMS_PASSWORDLESS: return TEXT("sms_passwordless");
		case FAuthConnection::FARCASTER: return TEXT("farcaster");
		default: return FString();
		}
	}

	FAuthConnection AuthConnectionFromString(const FString& Value)
	{
		if (Value.Equals(TEXT("google"), ESearchCase::IgnoreCase)) return FAuthConnection::GOOGLE;
		if (Value.Equals(TEXT("facebook"), ESearchCase::IgnoreCase)) return FAuthConnection::FACEBOOK;
		if (Value.Equals(TEXT("reddit"), ESearchCase::IgnoreCase)) return FAuthConnection::REDDIT;
		if (Value.Equals(TEXT("discord"), ESearchCase::IgnoreCase)) return FAuthConnection::DISCORD;
		if (Value.Equals(TEXT("twitch"), ESearchCase::IgnoreCase)) return FAuthConnection::TWITCH;
		if (Value.Equals(TEXT("apple"), ESearchCase::IgnoreCase)) return FAuthConnection::APPLE;
		if (Value.Equals(TEXT("line"), ESearchCase::IgnoreCase)) return FAuthConnection::LINE;
		if (Value.Equals(TEXT("github"), ESearchCase::IgnoreCase)) return FAuthConnection::GITHUB;
		if (Value.Equals(TEXT("kakao"), ESearchCase::IgnoreCase)) return FAuthConnection::KAKAO;
		if (Value.Equals(TEXT("linkedin"), ESearchCase::IgnoreCase)) return FAuthConnection::LINKEDIN;
		if (Value.Equals(TEXT("twitter"), ESearchCase::IgnoreCase)) return FAuthConnection::TWITTER;
		if (Value.Equals(TEXT("weibo"), ESearchCase::IgnoreCase)) return FAuthConnection::WEIBO;
		if (Value.Equals(TEXT("wechat"), ESearchCase::IgnoreCase)) return FAuthConnection::WECHAT;
		if (Value.Equals(TEXT("email_passwordless"), ESearchCase::IgnoreCase)) return FAuthConnection::EMAIL_PASSWORDLESS;
		if (Value.Equals(TEXT("email_password"), ESearchCase::IgnoreCase)) return FAuthConnection::EMAIL_PASSWORD;
		if (Value.Equals(TEXT("jwt"), ESearchCase::IgnoreCase) || Value.Equals(TEXT("custom"), ESearchCase::IgnoreCase)) return FAuthConnection::CUSTOM;
		if (Value.Equals(TEXT("sms_passwordless"), ESearchCase::IgnoreCase)) return FAuthConnection::SMS_PASSWORDLESS;
		if (Value.Equals(TEXT("farcaster"), ESearchCase::IgnoreCase)) return FAuthConnection::FARCASTER;
		return FAuthConnection::NONE;
	}

	FString NetworkToString(FNetwork Network)
	{
		switch (Network)
		{
		case FNetwork::MAINNET: return TEXT("mainnet");
		case FNetwork::TESTNET: return TEXT("testnet");
		case FNetwork::CYAN: return TEXT("cyan");
		case FNetwork::AQUA: return TEXT("aqua");
		case FNetwork::SAPPHIRE_DEVNET: return TEXT("sapphire_devnet");
		default: return TEXT("sapphire_mainnet");
		}
	}

	FString BuildEnvToString(FBuildEnv BuildEnv)
	{
		switch (BuildEnv)
		{
		case FBuildEnv::STAGING: return TEXT("staging");
		case FBuildEnv::TESTING: return TEXT("testing");
		default: return TEXT("production");
		}
	}

	FString MfaLevelToString(FMFALevel Level)
	{
		switch (Level)
		{
		case FMFALevel::MANDATORY: return TEXT("mandatory");
		case FMFALevel::NONE: return TEXT("none");
		default: return TEXT("optional");
		}
	}

	FString ConfirmationToString(FConfirmationStrategy Strategy)
	{
		switch (Strategy)
		{
		case FConfirmationStrategy::POPUP: return TEXT("popup");
		case FConfirmationStrategy::MODAL: return TEXT("modal");
		case FConfirmationStrategy::AUTO_APPROVE: return TEXT("auto-approve");
		default: return TEXT("default");
		}
	}

	FString ChainNamespaceToString(FChainNamespace ChainNamespace)
	{
		return ChainNamespace == FChainNamespace::SOLANA ? TEXT("solana") : TEXT("eip155");
	}

	TSharedRef<FJsonObject> ChainToJson(const FChainConfig& Chain)
	{
		TSharedRef<FJsonObject> Object = MakeShared<FJsonObject>();
		Object->SetStringField(TEXT("chainNamespace"), ChainNamespaceToString(Chain.chainNamespace));
		Object->SetNumberField(TEXT("decimals"), Chain.decimals);
		if (!Chain.blockExplorerUrl.IsEmpty()) Object->SetStringField(TEXT("blockExplorerUrl"), Chain.blockExplorerUrl);
		if (!Chain.chainId.IsEmpty()) Object->SetStringField(TEXT("chainId"), Chain.chainId);
		if (!Chain.displayName.IsEmpty()) Object->SetStringField(TEXT("displayName"), Chain.displayName);
		if (!Chain.logo.IsEmpty()) Object->SetStringField(TEXT("logo"), Chain.logo);
		if (!Chain.rpcTarget.IsEmpty()) Object->SetStringField(TEXT("rpcTarget"), Chain.rpcTarget);
		if (!Chain.ticker.IsEmpty()) Object->SetStringField(TEXT("ticker"), Chain.ticker);
		if (!Chain.tickerName.IsEmpty()) Object->SetStringField(TEXT("tickerName"), Chain.tickerName);
		return Object;
	}

	bool DecodeRedirectJson(const FString& Input, FString& OutJson)
	{
		FString Encoded = Input;
		const int32 Marker = Encoded.Find(TEXT("b64Params="), ESearchCase::IgnoreCase, ESearchDir::FromEnd);
		if (Marker != INDEX_NONE)
		{
			Encoded = Encoded.Mid(Marker + 10);
		}
		int32 Cut = Encoded.Find(TEXT("&"));
		if (Cut != INDEX_NONE)
		{
			Encoded = Encoded.Left(Cut);
		}
		Encoded = FGenericPlatformHttp::UrlDecode(Encoded.TrimStartAndEnd());
		Encoded.ReplaceInline(TEXT("-"), TEXT("+"));
		Encoded.ReplaceInline(TEXT("_"), TEXT("/"));
		while (Encoded.Len() % 4 != 0)
		{
			Encoded += TEXT("=");
		}

		TArray<uint8> Bytes;
		if (!FBase64::Decode(Encoded, Bytes) || Bytes.Num() == 0)
		{
			return false;
		}
		const FUTF8ToTCHAR Convert(reinterpret_cast<const ANSICHAR*>(Bytes.GetData()), Bytes.Num());
		OutJson = FString(Convert.Length(), Convert.Get());
		return OutJson.Contains(TEXT("{"));
	}

	void AddStringIfSet(const TSharedRef<FJsonObject>& Object, const TCHAR* Key, const FString& Value)
	{
		if (!Value.IsEmpty())
		{
			Object->SetStringField(Key, Value);
		}
	}
}

#if PLATFORM_ANDROID
JNI_METHOD void Java_com_epicgames_unreal_GameActivity_onDeepLink(JNIEnv* env, jclass clazz, jstring uri) {
	if (JNIEnv* Env = FAndroidApplication::GetJavaEnv(true)) {
		const char* UTFString = Env->GetStringUTFChars(uri, 0);
		FString result = FString(UTF8_TO_TCHAR(UTFString));
		if (thiz_instance)
		{
			thiz_instance->setResultUrl(result);
		}
		Env->ReleaseStringUTFChars(uri, UTFString);
		Env->DeleteLocalRef(uri);
	}
}

void UWeb3Auth::CallJniVoidMethod(JNIEnv* Env, const jclass Class, jmethodID Method, ...) {
	va_list Args;
	va_start(Args, Method);
	Env->CallStaticVoidMethodV(Class, Method, Args);
	va_end(Args);
	Env->DeleteLocalRef(Class);
}
#endif

UWeb3Auth::UWeb3Auth()
	: crypto(nullptr)
	, web3AuthApi(nullptr)
	, authSessionManager(nullptr)
	, keyStoreUtils(nullptr)
{
	bIsRequestResponse = false;
}

FSignResponse UWeb3Auth::signResponse;

void UWeb3Auth::Initialize(FSubsystemCollectionBase& Collection) {
	Super::Initialize(Collection);
	this->crypto = NewObject<UECCrypto>(this);
	this->keyStoreUtils = NewObject<UKeyStoreUtils>(this);
	this->authSessionManager = NewObject<UAuthSessionManager>(this);
	this->web3AuthApi = UWeb3AuthApi::GetInstance();
}

void UWeb3Auth::Deinitialize() {
	Super::Deinitialize();
	FHttpServerModule::Get().StopAllListeners();
	for (auto route : httpRoutes) {
		route.Key->UnbindRoute(route.Value);
	}
	httpRoutes.Empty();
	this->crypto = nullptr;
	this->web3AuthApi = nullptr;
	this->authSessionManager = nullptr;
	this->keyStoreUtils = nullptr;
}

void UWeb3Auth::ApplyBuildEnvUrls()
{
	const FServiceUrls Urls = UrlsFor(web3AuthOptions.buildEnv);
	web3AuthOptions.sdkUrl = Urls.Sdk;
	web3AuthOptions.walletSdkUrl = Urls.Wallet;
	web3AuthOptions.dashboardUrl = Urls.Dashboard;
	web3AuthOptions.citadelServerUrl = Urls.Citadel;
	web3AuthOptions.storageServerUrl = Urls.Storage;
	web3AuthOptions.sessionSocketUrl = Urls.Socket;
}

int32 UWeb3Auth::ResolveSessionTime() const
{
	return web3AuthOptions.sessionTime > 0 ? web3AuthOptions.sessionTime : DefaultSessionTimeSeconds;
}

FString UWeb3Auth::ResolveSessionNamespace() const
{
	if (!web3AuthOptions.sessionNamespace.IsEmpty())
	{
		return web3AuthOptions.sessionNamespace;
	}
	if (web3AuthOptions.useSFAKey)
	{
		return TEXT("sfa");
	}
	return FString();
}

FString UWeb3Auth::ResolveAaProvider() const
{
	if (web3AuthOptions.accountAbstractionConfig.IsEmpty())
	{
		return FString();
	}
	TSharedPtr<FJsonObject> Json;
	const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(web3AuthOptions.accountAbstractionConfig);
	if (!FJsonSerializer::Deserialize(Reader, Json) || !Json.IsValid())
	{
		return FString();
	}
	FString Value;
	static const TCHAR* Keys[] = { TEXT("smartAccountType"), TEXT("smart_account_type"), TEXT("aaProvider"), TEXT("aa_provider") };
	for (const TCHAR* Key : Keys)
	{
		if (Json->TryGetStringField(Key, Value) && !Value.IsEmpty())
		{
			return Value.ToLower();
		}
	}
	return FString();
}

void UWeb3Auth::TrackEvent(const FString& EventName, const FString& Key, const FString& Value) const
{
	TMap<FString, FString> Properties;
	if (!Key.IsEmpty())
	{
		Properties.Add(Key, Value);
	}
	TrackEvent(EventName, Properties);
}

void UWeb3Auth::TrackEvent(const FString& EventName, const TMap<FString, FString>& Properties) const
{
	TMap<FString, FString> Props = Properties;
	const int32 DurationMs = FMath::Max(0, FMath::RoundToInt((FPlatformTime::Seconds() - flowStartSeconds) * 1000.0));
	Props.Add(TEXT("duration"), FString::FromInt(DurationMs));
	Props.Add(TEXT("integration_type"), TEXT("unreal"));
	FWeb3AuthAnalytics::Track(EventName, Props);
}

void UWeb3Auth::setOptions(FWeb3AuthOptions options) {
	this->web3AuthOptions = options;
	if (!this->crypto || !this->keyStoreUtils || !this->authSessionManager || !this->web3AuthApi)
	{
		UE_LOG(LogTemp, Error, TEXT("Web3Auth subsystem is not initialized"));
		return;
	}

	ApplyBuildEnvUrls();
	flowStartSeconds = FPlatformTime::Seconds();
	authSessionManager->Configure(web3AuthOptions.citadelServerUrl, crypto, keyStoreUtils);

	TMap<FString, FString> Globals;
	Globals.Add(TEXT("web3auth_client_id"), web3AuthOptions.clientId);
	Globals.Add(TEXT("web3auth_network"), NetworkToString(web3AuthOptions.network));
	Globals.Add(TEXT("auth_build_env"), BuildEnvToString(web3AuthOptions.buildEnv));
	Globals.Add(TEXT("integration_type"), TEXT("unreal"));
	FWeb3AuthAnalytics::SetGlobalProperties(Globals);

	pendingAction = TEXT("rehydrate");
	const FServiceUrls Urls = UrlsFor(web3AuthOptions.buildEnv);
	FOnProjectConfig ConfigCallback;
	ConfigCallback.BindLambda([this](bool bSuccess, FString Json)
		{
			if (bSuccess)
			{
				ApplyProjectConfig(Json);
				TMap<FString, FString> InitProps;
				InitProps.Add(TEXT("session_time"), FString::FromInt(ResolveSessionTime()));
				InitProps.Add(TEXT("whitelabel_app_name"), web3AuthOptions.whiteLabel.appName);
				InitProps.Add(TEXT("whitelabel_tnc_link_enabled"), web3AuthOptions.whiteLabel.tncLink.IsEmpty() ? TEXT("false") : TEXT("true"));
				InitProps.Add(TEXT("whitelabel_privacy_policy_enabled"), web3AuthOptions.whiteLabel.privacyPolicy.IsEmpty() ? TEXT("false") : TEXT("true"));
				InitProps.Add(TEXT("team_id"), FString::FromInt(projectTeamId));
				InitProps.Add(TEXT("aa_use_with_external_wallet"), web3AuthOptions.useAAWithExternalWallet ? TEXT("true") : TEXT("false"));
				TrackEvent(TEXT("SDK Initialization Completed"), InitProps);
			}
			else
			{
				TrackEvent(TEXT("SDK Initialization Failed"), TEXT("error_message"), TEXT("Fetch project config API error"));
			}
			AuthorizeStoredSession();
		});
	web3AuthApi->FetchProjectConfig(
		Urls.Signer,
		web3AuthOptions.clientId,
		NetworkToString(web3AuthOptions.network),
		BuildEnvToString(web3AuthOptions.buildEnv),
		ResolveAaProvider(),
		ConfigCallback);
}

FSignResponse UWeb3Auth::getSignResponse()
{
	return signResponse;
}

void UWeb3Auth::setSignResponse(const FSignResponse response)
{
	signResponse = response;
}

TSharedPtr<FJsonObject> UWeb3Auth::BuildLoginParamsJson(const FLoginParams& LoginParams) const
{
	TSharedRef<FJsonObject> Params = MakeShared<FJsonObject>();
	const FAuthConnection ResolvedConnection = LoginParams.authConnection != FAuthConnection::NONE
		? LoginParams.authConnection
		: AuthConnectionFromString(LoginParams.loginProvider);
	const FString Connection = AuthConnectionToString(ResolvedConnection);
	AddStringIfSet(Params, TEXT("authConnection"), Connection);
	AddStringIfSet(Params, TEXT("authConnectionId"), LoginParams.authConnectionId);
	AddStringIfSet(Params, TEXT("groupedAuthConnectionId"), LoginParams.groupedAuthConnectionId);
	AddStringIfSet(Params, TEXT("dappShare"), LoginParams.dappShare);
	AddStringIfSet(Params, TEXT("appState"), LoginParams.appState);
	AddStringIfSet(Params, TEXT("redirectUrl"), LoginParams.redirectUrl);
	AddStringIfSet(Params, TEXT("dappUrl"), LoginParams.dappUrl);
	AddStringIfSet(Params, TEXT("loginHint"), LoginParams.loginHint);
	AddStringIfSet(Params, TEXT("recordId"), LoginParams.recordId);
	AddStringIfSet(Params, TEXT("loginSource"), LoginParams.loginSource);

	TSharedPtr<FJsonObject> Extra = LoginParams.extraLoginOptions.getJsonObject();
	if (!LoginParams.loginHint.IsEmpty())
	{
		if (!Extra.IsValid())
		{
			Extra = MakeShared<FJsonObject>();
		}
		if (!Extra->HasField(TEXT("login_hint")))
		{
			Extra->SetStringField(TEXT("login_hint"), LoginParams.loginHint);
		}
	}
	if (!LoginParams.idToken.IsEmpty())
	{
		if (!Extra.IsValid())
		{
			Extra = MakeShared<FJsonObject>();
		}
		if (!Extra->HasField(TEXT("id_token")))
		{
			Extra->SetStringField(TEXT("id_token"), LoginParams.idToken);
		}
	}
	if (Extra.IsValid())
	{
		// Match Unity: ExtraLoginOptions.flow_type is always "code".
		Extra->SetStringField(TEXT("flow_type"), TEXT("code"));
		Params->SetObjectField(TEXT("extraLoginOptions"), Extra);
	}

	Params->SetStringField(TEXT("curve"), LoginParams.curve == FCurve::ED25519 ? TEXT("ed25519") : TEXT("secp256k1"));
	Params->SetStringField(TEXT("mfaLevel"), MfaLevelToString(LoginParams.mfaLevel));
	return Params;
}

TSharedPtr<FJsonObject> UWeb3Auth::BuildOptionsJson(bool bForManageMfa, bool bIncludeProjectChains) const
{
	TSharedRef<FJsonObject> Options = MakeShared<FJsonObject>();
	Options->SetStringField(TEXT("clientId"), web3AuthOptions.clientId);
	Options->SetStringField(TEXT("network"), NetworkToString(web3AuthOptions.network));
	Options->SetStringField(TEXT("buildEnv"), BuildEnvToString(web3AuthOptions.buildEnv));
	AddStringIfSet(Options, TEXT("redirectUrl"), bForManageMfa ? web3AuthOptions.dashboardUrl : web3AuthOptions.redirectUrl);
	AddStringIfSet(Options, TEXT("sdkUrl"), web3AuthOptions.sdkUrl);
	AddStringIfSet(Options, TEXT("walletSdkUrl"), web3AuthOptions.walletSdkUrl);
	AddStringIfSet(Options, TEXT("dashboardUrl"), web3AuthOptions.dashboardUrl);
	AddStringIfSet(Options, TEXT("citadelServerUrl"), web3AuthOptions.citadelServerUrl);
	AddStringIfSet(Options, TEXT("storageServerUrl"), web3AuthOptions.storageServerUrl);
	AddStringIfSet(Options, TEXT("sessionSocketUrl"), web3AuthOptions.sessionSocketUrl);
	AddStringIfSet(Options, TEXT("sessionNamespace"), ResolveSessionNamespace());
	AddStringIfSet(Options, TEXT("defaultChainId"), web3AuthOptions.defaultChainId.IsEmpty() ? FString(TEXT("0x1")) : web3AuthOptions.defaultChainId);
	Options->SetBoolField(TEXT("includeUserDataInToken"), web3AuthOptions.includeUserDataInToken);
	Options->SetBoolField(TEXT("enableLogging"), web3AuthOptions.enableLogging);
	Options->SetBoolField(TEXT("useSFAKey"), web3AuthOptions.useSFAKey);
	Options->SetBoolField(TEXT("useCoreKitKey"), web3AuthOptions.useCoreKitKey);
	Options->SetNumberField(TEXT("sessionTime"), ResolveSessionTime());
	Options->SetStringField(TEXT("chainNamespace"), ChainNamespaceToString(web3AuthOptions.chainNamespace));

	if (!web3AuthOptions.whiteLabel.IsEmpty())
	{
		TSharedPtr<FJsonObject> WhiteLabel = MakeShared<FJsonObject>();
		FJsonObjectConverter::UStructToJsonObject(FWhiteLabelData::StaticStruct(), &web3AuthOptions.whiteLabel, WhiteLabel.ToSharedRef(), 0, 0);
		Options->SetObjectField(TEXT("whiteLabel"), WhiteLabel);
	}

	if (web3AuthOptions.originData.Num() > 0)
	{
		TSharedRef<FJsonObject> Origin = MakeShared<FJsonObject>();
		for (const TPair<FString, FString>& Pair : web3AuthOptions.originData)
		{
			Origin->SetStringField(Pair.Key, Pair.Value);
		}
		Options->SetObjectField(TEXT("originData"), Origin);
	}

	if (!(web3AuthOptions.mfaSettings == FMfaSettings()))
	{
		TSharedPtr<FJsonObject> Mfa = MakeShared<FJsonObject>();
		FJsonObjectConverter::UStructToJsonObject(FMfaSettings::StaticStruct(), &web3AuthOptions.mfaSettings, Mfa.ToSharedRef(), 0, 0);
		Options->SetObjectField(TEXT("mfaSettings"), Mfa);
	}

	TArray<FAuthConnectionConfig> ConnectionItems = web3AuthOptions.authConnectionConfig;
	if (ConnectionItems.Num() == 0)
	{
		for (const TPair<FString, FLoginConfigItem>& Pair : web3AuthOptions.loginConfig)
		{
			FAuthConnectionConfig Item;
			Item.authConnectionId = Pair.Value.verifier.IsEmpty() ? Pair.Key : Pair.Value.verifier;
			const FString TypeName = Pair.Value.typeOfLogin.IsEmpty() ? Pair.Key : Pair.Value.typeOfLogin;
			Item.authConnection = AuthConnectionFromString(TypeName);
			Item.name = Pair.Value.name;
			Item.description = Pair.Value.description;
			Item.clientId = Pair.Value.clientId;
			Item.logoHover = Pair.Value.logoHover;
			Item.logoLight = Pair.Value.logoLight;
			Item.logoDark = Pair.Value.logoDark;
			Item.mainOption = Pair.Value.mainOption;
			Item.showOnModal = Pair.Value.showOnModal;
			Item.showOnDesktop = Pair.Value.showOnDesktop;
			Item.showOnMobile = Pair.Value.showOnMobile;
			ConnectionItems.Add(Item);
		}
	}

	if (ConnectionItems.Num() > 0)
	{
		TArray<TSharedPtr<FJsonValue>> Connections;
		for (const FAuthConnectionConfig& Item : ConnectionItems)
		{
			TSharedRef<FJsonObject> Connection = MakeShared<FJsonObject>();
			AddStringIfSet(Connection, TEXT("authConnection"), AuthConnectionToString(Item.authConnection));
			AddStringIfSet(Connection, TEXT("authConnectionId"), Item.authConnectionId);
			AddStringIfSet(Connection, TEXT("groupedAuthConnectionId"), Item.groupedAuthConnectionId);
			AddStringIfSet(Connection, TEXT("name"), Item.name);
			AddStringIfSet(Connection, TEXT("description"), Item.description);
			AddStringIfSet(Connection, TEXT("clientId"), Item.clientId);
			AddStringIfSet(Connection, TEXT("logoHover"), Item.logoHover);
			AddStringIfSet(Connection, TEXT("logoLight"), Item.logoLight);
			AddStringIfSet(Connection, TEXT("logoDark"), Item.logoDark);
			Connection->SetBoolField(TEXT("mainOption"), Item.mainOption);
			Connection->SetBoolField(TEXT("showOnModal"), Item.showOnModal);
			Connection->SetBoolField(TEXT("showOnDesktop"), Item.showOnDesktop);
			Connection->SetBoolField(TEXT("showOnMobile"), Item.showOnMobile);
			Connections.Add(MakeShared<FJsonValueObject>(Connection));
		}
		Options->SetArrayField(TEXT("authConnectionConfig"), Connections);
	}

	if (!web3AuthOptions.chainConfig.chainId.IsEmpty())
	{
		Options->SetObjectField(TEXT("chainConfig"), ChainToJson(web3AuthOptions.chainConfig));
	}

	if (bIncludeProjectChains && projectChains.Num() > 0)
	{
		TArray<TSharedPtr<FJsonValue>> Chains;
		for (const FChainConfig& Chain : projectChains)
		{
			Chains.Add(MakeShared<FJsonValueObject>(ChainToJson(Chain)));
		}
		Options->SetArrayField(TEXT("chains"), Chains);
		const FString FirstChainId = projectChains[0].chainId.IsEmpty() ? web3AuthOptions.defaultChainId : projectChains[0].chainId;
		Options->SetStringField(TEXT("defaultChainId"), FirstChainId);
		Options->SetStringField(TEXT("chainId"), FirstChainId);
	}

	if (!smartAccountsJson.IsEmpty())
	{
		TSharedPtr<FJsonObject> SmartAccounts;
		const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(smartAccountsJson);
		if (FJsonSerializer::Deserialize(Reader, SmartAccounts) && SmartAccounts.IsValid())
		{
			Options->SetObjectField(TEXT("accountAbstractionConfig"), SmartAccounts);
		}
	}
	else
	{
		AddStringIfSet(Options, TEXT("accountAbstractionConfig"), web3AuthOptions.accountAbstractionConfig);
	}

	TSharedRef<FJsonObject> WalletServices = MakeShared<FJsonObject>();
	WalletServices->SetStringField(TEXT("confirmationStrategy"), ConfirmationToString(web3AuthOptions.walletServicesConfig.confirmationStrategy));
	if (web3AuthOptions.walletServicesConfig.bEnableKeyExportSet)
	{
		WalletServices->SetBoolField(TEXT("enableKeyExport"), web3AuthOptions.walletServicesConfig.enableKeyExport);
	}
	if (!web3AuthOptions.walletServicesConfig.whiteLabel.IsEmpty() || web3AuthOptions.walletServicesConfig.whiteLabel.theme.Num() > 0)
	{
		TSharedPtr<FJsonObject> WalletWhiteLabel = MakeShared<FJsonObject>();
		FJsonObjectConverter::UStructToJsonObject(FWhiteLabelData::StaticStruct(), &web3AuthOptions.walletServicesConfig.whiteLabel, WalletWhiteLabel.ToSharedRef(), 0, 0);
		WalletServices->SetObjectField(TEXT("whiteLabel"), WalletWhiteLabel);
	}
	Options->SetObjectField(TEXT("walletServicesConfig"), WalletServices);

	AddStringIfSet(Options, TEXT("walletConnectProjectId"), walletConnectProjectId);

	if (!projectConfigJson.IsEmpty())
	{
		TSharedPtr<FJsonObject> Root;
		const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(projectConfigJson);
		if (FJsonSerializer::Deserialize(Reader, Root) && Root.IsValid())
		{
			const TArray<TSharedPtr<FJsonValue>>* Embedded = nullptr;
			if (Root->TryGetArrayField(TEXT("embeddedWalletAuth"), Embedded) && Embedded)
			{
				Options->SetArrayField(TEXT("embeddedWalletAuth"), *Embedded);
			}
		}
	}
	return Options;
}

void UWeb3Auth::LaunchAuthRequest(const FString& Path, FLoginParams LoginParams, bool bHasLoginParams)
{
	if (!crypto || !authSessionManager)
	{
		return;
	}

	const bool bManageMfa = Path.Equals(TEXT("manage_mfa"));
	const bool bMfa = bManageMfa || Path.Equals(TEXT("enable_mfa"));
	if (bMfa && !LoginParams.idToken.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("idToken cannot be passed to %s"), *Path);
		if (bManageMfa) { (void)manageMfaEvent.ExecuteIfBound(false); }
		else { (void)mfaEvent.ExecuteIfBound(false); }
		return;
	}

	FString AppRedirect = web3AuthOptions.redirectUrl;
	FString CompleteRedirect;
#if !PLATFORM_ANDROID && !PLATFORM_IOS
	const FString LocalRedirect = startLocalWebServer();
	if (LocalRedirect.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Failed to start the local redirect server"));
		return;
	}
	// The auth page appends #b64Params to this URL. Only /complete serves the page that posts the hash to /auth.
	CompleteRedirect = LocalRedirect.EndsWith(TEXT("/")) ? LocalRedirect : LocalRedirect + TEXT("/");
	AppRedirect = CompleteRedirect;
	AppRedirect.ReplaceInline(TEXT("/complete/"), TEXT(""));
#endif
	this->redirecturl = AppRedirect;
	if (keyStoreUtils)
	{
		keyStoreUtils->UpdateSession(FString(), FString(), FString(), FString(), AppRedirect);
	}

	const FString RawSessionKey = crypto->generateRandomSessionKey();
	if (RawSessionKey.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Failed to generate login session key"));
		return;
	}
	const FString SessionKey = UAuthSessionManager::NormalizeSessionId(RawSessionKey);
	const FString RecordId = (bHasLoginParams && !LoginParams.recordId.IsEmpty())
		? LoginParams.recordId
		: GenerateRecordId();
	const FString LoginSource = (bHasLoginParams && !LoginParams.loginSource.IsEmpty())
		? LoginParams.loginSource
		: FString(LoginSourceUnreal);

	TSharedPtr<FJsonObject> Params = bHasLoginParams ? BuildLoginParamsJson(LoginParams) : MakeShared<FJsonObject>();
	const FString BrowserRedirect = bManageMfa
		? web3AuthOptions.dashboardUrl
		: (CompleteRedirect.IsEmpty() ? AppRedirect : CompleteRedirect);
	Params->SetStringField(TEXT("redirectUrl"), BrowserRedirect);
	if (bManageMfa)
	{
		Params->SetStringField(TEXT("dappUrl"), CompleteRedirect.IsEmpty() ? AppRedirect : CompleteRedirect);
	}

	if (bMfa)
	{
		if (!web3AuthResponse.userInfo.authConnection.IsEmpty())
		{
			Params->SetStringField(TEXT("authConnection"), web3AuthResponse.userInfo.authConnection);
		}
		if (!web3AuthResponse.userInfo.authConnectionId.IsEmpty())
		{
			Params->SetStringField(TEXT("authConnectionId"), web3AuthResponse.userInfo.authConnectionId);
		}
		if (!web3AuthResponse.userInfo.groupedAuthConnectionId.IsEmpty())
		{
			Params->SetStringField(TEXT("groupedAuthConnectionId"), web3AuthResponse.userInfo.groupedAuthConnectionId);
		}

		TSharedPtr<FJsonObject> Extra = MakeShared<FJsonObject>();
		const TSharedPtr<FJsonObject>* ExistingExtra = nullptr;
		if (Params->TryGetObjectField(TEXT("extraLoginOptions"), ExistingExtra) && ExistingExtra && ExistingExtra->IsValid())
		{
			Extra = *ExistingExtra;
		}
		const FString LoginHint = web3AuthResponse.userInfo.userId.IsEmpty()
			? web3AuthResponse.userInfo.verifierId
			: web3AuthResponse.userInfo.userId;
		if (!LoginHint.IsEmpty())
		{
			Extra->SetStringField(TEXT("login_hint"), LoginHint);
		}
		Params->SetObjectField(TEXT("extraLoginOptions"), Extra);
		Params->SetStringField(TEXT("mfaLevel"), TEXT("mandatory"));

		TSharedRef<FJsonObject> AppState = MakeShared<FJsonObject>();
		AppState->SetStringField(TEXT("loginId"), SessionKey);
		if (bManageMfa)
		{
			AppState->SetStringField(TEXT("recordId"), RecordId);
		}
		else
		{
			AppState->SetStringField(TEXT("platform"), TEXT("unreal"));
		}
		Params->SetStringField(TEXT("appState"), ToBase64Url(SerializeJson(AppState)));
	}

	TSharedPtr<FJsonObject> Options = BuildOptionsJson(bManageMfa, true);
	Options->SetStringField(TEXT("redirectUrl"), BrowserRedirect);

	TSharedRef<FJsonObject> ParamMap = MakeShared<FJsonObject>();
	ParamMap->SetObjectField(TEXT("options"), Options.ToSharedRef());
	ParamMap->SetObjectField(TEXT("params"), Params.ToSharedRef());
	ParamMap->SetStringField(TEXT("actionType"), Path);
	if (bMfa)
	{
		AddStringIfSet(ParamMap, TEXT("sessionId"), authSessionManager->GetSessionId());
		AddStringIfSet(ParamMap, TEXT("accessToken"), authSessionManager->GetAccessToken());
	}

	const FString AllowedOrigin = AppRedirect.IsEmpty() ? FString(TEXT("*")) : AppRedirect;
	FOnCreateSession Created;
	Created.BindLambda([this, SessionKey, RecordId, LoginSource](bool bSuccess)
	{
		if (!bSuccess)
		{
			TrackEvent(TEXT("Connection Failed"), TEXT("error_message"), TEXT("CreateSession failed"));
			return;
		}

		TSharedRef<FJsonObject> HashParams = MakeShared<FJsonObject>();
		HashParams->SetStringField(TEXT("loginId"), SessionKey);
		HashParams->SetStringField(TEXT("recordId"), RecordId);
		HashParams->SetStringField(TEXT("loginSource"), LoginSource);
		const FString Namespace = ResolveSessionNamespace();
		AddStringIfSet(HashParams, TEXT("sessionNamespace"), Namespace);
		AddStringIfSet(HashParams, TEXT("storageServerUrl"), web3AuthOptions.storageServerUrl);
		bIsRequestResponse = false;
		OpenHashedUrl(web3AuthOptions.sdkUrl, TEXT("start"), HashParams);
	});
	CreateEncryptedSession(SerializeJson(ParamMap), SessionKey, AllowedOrigin, Created);
}

void UWeb3Auth::processLogin(FLoginParams loginParams) {
	pendingAction = TEXT("login");
	flowStartSeconds = FPlatformTime::Seconds();
	TrackEvent(TEXT("Connection Started"), TEXT("auth_connection"), AuthConnectionToString(loginParams.authConnection));
	LaunchAuthRequest(TEXT("login"), loginParams, true);
}

void UWeb3Auth::enableMFA(FLoginParams loginParams) {
	pendingAction = TEXT("enable_mfa");
	flowStartSeconds = FPlatformTime::Seconds();
	TrackEvent(TEXT("MFA Enablement Started"));
	if (!authSessionManager || authSessionManager->GetSessionId().IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("SessionId not found. Please login first."));
		TrackEvent(TEXT("MFA Enablement Failed"), TEXT("error_message"), TEXT("SessionId not found"));
		(void)mfaEvent.ExecuteIfBound(false);
		return;
	}

	FOnCitadelAuthorize Authorized;
	Authorized.BindLambda([this, loginParams](bool bSuccess, FString Payload)
	{
		if (!bSuccess || !ParseAuthorizedPayload(Payload))
		{
			TrackEvent(TEXT("MFA Enablement Failed"), TEXT("error_message"), TEXT("Session refresh failed"));
			(void)mfaEvent.ExecuteIfBound(false);
			return;
		}
		LaunchAuthRequest(TEXT("enable_mfa"), loginParams, true);
	});
	authSessionManager->Authorize(Authorized);
}

void UWeb3Auth::manageMFA(FLoginParams loginParams) {
	pendingAction = TEXT("manage_mfa");
	flowStartSeconds = FPlatformTime::Seconds();
	TrackEvent(TEXT("MFA Management Started"));
	if (!authSessionManager || authSessionManager->GetSessionId().IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("SessionId not found. Please login first."));
		TrackEvent(TEXT("MFA Management Failed"), TEXT("error_message"), TEXT("SessionId not found"));
		(void)manageMfaEvent.ExecuteIfBound(false);
		return;
	}

	FOnCitadelAuthorize Authorized;
	Authorized.BindLambda([this, loginParams](bool bSuccess, FString Payload)
	{
		if (!bSuccess || !ParseAuthorizedPayload(Payload))
		{
			TrackEvent(TEXT("MFA Management Failed"), TEXT("error_message"), TEXT("Session refresh failed"));
			(void)manageMfaEvent.ExecuteIfBound(false);
			return;
		}
		LaunchAuthRequest(TEXT("manage_mfa"), loginParams, true);
	});
	authSessionManager->Authorize(Authorized);
}

void UWeb3Auth::processLogout() {
	pendingAction = TEXT("logout");
	flowStartSeconds = FPlatformTime::Seconds();
	TrackEvent(TEXT("Logout Started"));
	if (!authSessionManager)
	{
		if (keyStoreUtils) { keyStoreUtils->Clear(); }
		(void)logoutEvent.ExecuteIfBound();
		return;
	}

	FOnCitadelLogout LoggedOut;
	LoggedOut.BindLambda([this]()
	{
		this->sessionId.Empty();
		web3AuthResponse = FWeb3AuthResponse();
		TrackEvent(TEXT("Logout Completed"));
		(void)this->logoutEvent.ExecuteIfBound();
	});
	authSessionManager->Logout(LoggedOut);
}

void UWeb3Auth::CreateEncryptedSession(const FString& JsonData, const FString& SessionKey, const FString& AllowedOrigin, FOnCreateSession Callback)
{
	if (!crypto || !web3AuthApi)
	{
		Callback.ExecuteIfBound(false);
		return;
	}

	const FString PrivateKey = UAuthSessionManager::Strip0x(SessionKey);
	const FString EphemPublicKey = crypto->generatePublicKey(PrivateKey);
	const FString IvKey = crypto->generateRandomBytes(16);
	FString MacKeyHex;
	const FString EncryptedData = crypto->encrypt(JsonData, PrivateKey, EphemPublicKey, IvKey, MacKeyHex);
	const FString FinalMac = crypto->getMac(EncryptedData, EphemPublicKey, IvKey, MacKeyHex);
	if (!crypto->hmacSha256Verify(MacKeyHex, crypto->getCombinedData(EncryptedData, EphemPublicKey, IvKey), FinalMac))
	{
		UE_LOG(LogTemp, Error, TEXT("Bad MAC error during encryption"));
		Callback.ExecuteIfBound(false);
		return;
	}

	FShareMetaData ShareMetaData;
	ShareMetaData.ciphertext = EncryptedData;
	ShareMetaData.ephemPublicKey = EphemPublicKey;
	ShareMetaData.iv = IvKey;
	ShareMetaData.mac = FinalMac;

	TSharedRef<FJsonObject> ShareObject = MakeShared<FJsonObject>();
	FJsonObjectConverter::UStructToJsonObject(FShareMetaData::StaticStruct(), &ShareMetaData, ShareObject, 0, 0);
	const FString ShareJson = SerializeJson(ShareObject);

	FLogoutApiRequest Request;
	Request.data = ShareJson;
	Request.key = EphemPublicKey;
	Request.signature = crypto->generateECDSASignature(PrivateKey, ShareJson);
	Request.timeout = FMath::Min(ResolveSessionTime(), DefaultSessionTimeSeconds);
	Request.allowedOrigin = AllowedOrigin.IsEmpty() ? FString(TEXT("*")) : AllowedOrigin;
	Request.sessionNamespace = ResolveSessionNamespace();
	web3AuthApi->CreateSession(web3AuthOptions.storageServerUrl, Request, Callback);
}

void UWeb3Auth::launchWalletServices(FChainConfig chainConfig) {
	flowStartSeconds = FPlatformTime::Seconds();
	TrackEvent(TEXT("Wallet UI Clicked"));
	pendingAction = TEXT("wallet");
	if (!crypto || !authSessionManager || authSessionManager->GetSessionId().IsEmpty() || authSessionManager->GetAccessToken().IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Missing citadel session. Please login first."));
		TrackEvent(TEXT("Wallet Services Failed"), TEXT("error_message"), TEXT("Missing citadel session"));
		return;
	}
	if (projectChains.Num() == 0 && chainConfig.chainId.IsEmpty() && web3AuthOptions.chainConfig.chainId.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("No chain config available for wallet services"));
		TrackEvent(TEXT("Wallet Services Failed"), TEXT("error_message"), TEXT("Missing chain config"));
		return;
	}

	if (!chainConfig.chainId.IsEmpty())
	{
		web3AuthOptions.chainConfig = chainConfig;
	}

	TSharedPtr<FJsonObject> Options = BuildOptionsJson(false, true);
	FString AllowedOrigin;
	if (!PrepareWalletRedirect(Options, AllowedOrigin))
	{
		TrackEvent(TEXT("Wallet Services Failed"), TEXT("error_message"), TEXT("Failed to start the local redirect server"));
		return;
	}
	TSharedRef<FJsonObject> ParamMap = MakeShared<FJsonObject>();
	ParamMap->SetObjectField(TEXT("options"), Options.ToSharedRef());
	const FString RawSessionKey = crypto->generateRandomSessionKey();
	if (RawSessionKey.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Failed to generate wallet session key"));
		return;
	}
	const FString SessionKey = UAuthSessionManager::NormalizeSessionId(RawSessionKey);
	FOnCreateSession Created;
	Created.BindLambda([this, SessionKey](bool bSuccess)
	{
		if (!bSuccess)
		{
			TrackEvent(TEXT("Wallet Services Failed"), TEXT("error_message"), TEXT("CreateSession failed"));
			return;
		}
		TSharedRef<FJsonObject> HashParams = MakeShared<FJsonObject>();
		HashParams->SetStringField(TEXT("loginId"), UAuthSessionManager::PadSessionHex(SessionKey));
		HashParams->SetStringField(TEXT("sessionId"), UAuthSessionManager::PadSessionHex(authSessionManager->GetSessionId()));
		HashParams->SetStringField(TEXT("accessToken"), authSessionManager->GetAccessToken());
		AddStringIfSet(HashParams, TEXT("idToken"), authSessionManager->GetIdToken());
		AddStringIfSet(HashParams, TEXT("refreshToken"), authSessionManager->GetRefreshToken());
		HashParams->SetStringField(TEXT("platform"), TEXT("unreal"));
		AddStringIfSet(HashParams, TEXT("sessionNamespace"), ResolveSessionNamespace());
		bIsRequestResponse = false;
		OpenHashedUrl(web3AuthOptions.walletSdkUrl, TEXT("wallet"), HashParams);
	});
	CreateEncryptedSession(SerializeJson(ParamMap), SessionKey, AllowedOrigin, Created);
}

void UWeb3Auth::request(FChainConfig chainConfig, FString method, TArray<FString> requestParams, FString path)
{
	flowStartSeconds = FPlatformTime::Seconds();
	TrackEvent(TEXT("Request Function Started"), TEXT("method"), method);
	pendingAction = TEXT("request");
	if (!crypto || !authSessionManager || authSessionManager->GetSessionId().IsEmpty() || authSessionManager->GetAccessToken().IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Missing citadel session. Please login first."));
		TrackEvent(TEXT("Request Function Failed"), TEXT("error_message"), TEXT("Missing citadel session"));
		return;
	}

	if (!chainConfig.chainId.IsEmpty())
	{
		web3AuthOptions.chainConfig = chainConfig;
	}

	TSharedPtr<FJsonObject> Options = BuildOptionsJson(false, true);
	FString AllowedOrigin;
	if (!PrepareWalletRedirect(Options, AllowedOrigin))
	{
		TrackEvent(TEXT("Request Function Failed"), TEXT("error_message"), TEXT("Failed to start the local redirect server"));
		return;
	}
	TSharedRef<FJsonObject> ParamMap = MakeShared<FJsonObject>();
	ParamMap->SetObjectField(TEXT("options"), Options.ToSharedRef());
	const FString RawSessionKey = crypto->generateRandomSessionKey();
	if (RawSessionKey.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Failed to generate request session key"));
		return;
	}
	const FString SessionKey = UAuthSessionManager::NormalizeSessionId(RawSessionKey);
	FOnCreateSession Created;
	Created.BindLambda([this, SessionKey, method, requestParams, path](bool bSuccess)
	{
		if (!bSuccess)
		{
			TrackEvent(TEXT("Request Function Failed"), TEXT("error_message"), TEXT("CreateSession failed"));
			return;
		}

		TSharedRef<FJsonObject> RequestObject = MakeShared<FJsonObject>();
		RequestObject->SetStringField(TEXT("method"), method);
		TArray<TSharedPtr<FJsonValue>> Params;
		for (const FString& Param : requestParams)
		{
			TSharedPtr<FJsonObject> ParsedObject;
			const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Param);
			if (Param.StartsWith(TEXT("{")) && FJsonSerializer::Deserialize(Reader, ParsedObject) && ParsedObject.IsValid())
			{
				Params.Add(MakeShared<FJsonValueObject>(ParsedObject));
			}
			else
			{
				Params.Add(MakeShared<FJsonValueString>(Param));
			}
		}
		RequestObject->SetArrayField(TEXT("params"), Params);

		TSharedRef<FJsonObject> HashParams = MakeShared<FJsonObject>();
		HashParams->SetStringField(TEXT("loginId"), UAuthSessionManager::PadSessionHex(SessionKey));
		HashParams->SetStringField(TEXT("sessionId"), UAuthSessionManager::PadSessionHex(authSessionManager->GetSessionId()));
		HashParams->SetStringField(TEXT("accessToken"), authSessionManager->GetAccessToken());
		AddStringIfSet(HashParams, TEXT("idToken"), authSessionManager->GetIdToken());
		AddStringIfSet(HashParams, TEXT("refreshToken"), authSessionManager->GetRefreshToken());
		HashParams->SetStringField(TEXT("platform"), TEXT("unreal"));
		HashParams->SetStringField(TEXT("request"), SerializeJson(RequestObject));
		AddStringIfSet(HashParams, TEXT("sessionNamespace"), ResolveSessionNamespace());
		if (authSessionManager->GetIdToken().IsEmpty())
		{
			UE_LOG(LogTemp, Error, TEXT("Wallet request is missing idToken. Log in again before signing."));
		}
		bIsRequestResponse = true;
		OpenHashedUrl(web3AuthOptions.walletSdkUrl, path.IsEmpty() ? FString(TEXT("wallet/request")) : path, HashParams);
	});
	CreateEncryptedSession(SerializeJson(ParamMap), SessionKey, AllowedOrigin, Created);
}

void UWeb3Auth::OpenHashedUrl(const FString& BaseUrl, const FString& Path, const TSharedRef<FJsonObject>& HashParams)
{
	FString Url = BaseUrl;
	while (Url.EndsWith(TEXT("/")))
	{
		Url.LeftChopInline(1);
	}
	Url += TEXT("/") + Path + TEXT("#b64Params=") + ToBase64Url(SerializeJson(HashParams));
	OpenExternalUrl(Url);
}

void UWeb3Auth::OpenExternalUrl(const FString& Url)
{
#if PLATFORM_ANDROID
	thiz_instance = this;
	if (JNIEnv* Env = FAndroidApplication::GetJavaEnv(true))
	{
		jstring jurl = Env->NewStringUTF(TCHAR_TO_UTF8(*Url));
		jclass jbrowserViewClass = FAndroidApplication::FindJavaClass("com/Plugins/Web3AuthSDK/BrowserView");
		static jmethodID jlaunchUrl = FJavaWrapper::FindStaticMethod(Env, jbrowserViewClass, "launchUrl", "(Landroid/app/Activity;Ljava/lang/String;)V", false);
		CallJniVoidMethod(Env, jbrowserViewClass, jlaunchUrl, FJavaWrapper::GameActivityThis, jurl);
	}
#elif PLATFORM_IOS
	thiz_instance = this;
	[[WebAuthenticate Singleton] launchUrl:TCHAR_TO_ANSI(*Url)];
#else
	FPlatformProcess::LaunchURL(*Url, nullptr, nullptr);
#endif
}

void UWeb3Auth::setResultUrl(FString hash) {
	if (hash.IsEmpty()) {
		return;
	}

	FString Decoded;
	if (!DecodeRedirectJson(hash, Decoded))
	{
		UE_LOG(LogTemp, Warning, TEXT("Failed to decode redirect payload"));
		return;
	}

	TSharedPtr<FJsonObject> JsonObject;
	const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Decoded);
	if (!FJsonSerializer::Deserialize(Reader, JsonObject) || !JsonObject.IsValid())
	{
		UE_LOG(LogTemp, Warning, TEXT("Failed to parse redirect JSON"));
		return;
	}

	if (bIsRequestResponse)
	{
		JsonObject->TryGetBoolField(TEXT("success"), signResponse.success);
		JsonObject->TryGetStringField(TEXT("result"), signResponse.result);
		JsonObject->TryGetStringField(TEXT("error"), signResponse.error);
		setSignResponse(signResponse);
		bIsRequestResponse = false;
		if (signResponse.success)
		{
			TrackEvent(TEXT("Request Function Completed"));
		}
		else
		{
			TrackEvent(TEXT("Request Function Failed"), TEXT("error_message"), signResponse.error);
		}
		return;
	}

	FString ActionType;
	JsonObject->TryGetStringField(TEXT("actionType"), ActionType);
	if (ActionType.Equals(TEXT("manage_mfa")))
	{
		FString RedirectSessionId;
		FString AccessToken;
		FString RefreshToken;
		FString IdToken;
		JsonObject->TryGetStringField(TEXT("sessionId"), RedirectSessionId);
		JsonObject->TryGetStringField(TEXT("accessToken"), AccessToken);
		JsonObject->TryGetStringField(TEXT("refreshToken"), RefreshToken);
		JsonObject->TryGetStringField(TEXT("idToken"), IdToken);
		if (!RedirectSessionId.IsEmpty() && authSessionManager)
		{
			authSessionManager->SetTokens(RedirectSessionId, AccessToken, RefreshToken, IdToken);
			this->sessionId = authSessionManager->GetSessionId();
		}
		TrackEvent(TEXT("MFA Management Completed"));
		(void)manageMfaEvent.ExecuteIfBound(true);
		return;
	}

	FString RedirectSessionId;
	FString AccessToken;
	FString RefreshToken;
	FString IdToken;
	JsonObject->TryGetStringField(TEXT("sessionId"), RedirectSessionId);
	JsonObject->TryGetStringField(TEXT("accessToken"), AccessToken);
	JsonObject->TryGetStringField(TEXT("refreshToken"), RefreshToken);
	JsonObject->TryGetStringField(TEXT("idToken"), IdToken);
	if (RedirectSessionId.IsEmpty() || !authSessionManager)
	{
		TrackEvent(pendingAction.Equals(TEXT("enable_mfa")) ? TEXT("MFA Enablement Failed") : TEXT("Connection Failed"),
			TEXT("error_message"), TEXT("Redirect did not include sessionId"));
		return;
	}

	if (!authSessionManager->SetTokens(RedirectSessionId, AccessToken, RefreshToken, IdToken))
	{
		TrackEvent(TEXT("Connection Failed"), TEXT("error_message"), TEXT("Invalid sessionId"));
		return;
	}
	this->sessionId = authSessionManager->GetSessionId();
	if (keyStoreUtils)
	{
		keyStoreUtils->UpdateSession(FString(), FString(), FString(), FString(), this->redirecturl);
	}
	AuthorizeStoredSession();
}

FString UWeb3Auth::startLocalWebServer() {
	FHttpServerModule& httpServerModule = FHttpServerModule::Get();
	for (const TPair<TSharedPtr<IHttpRouter>, FHttpRouteHandle>& Route : httpRoutes)
	{
		if (Route.Key.IsValid())
		{
			Route.Key->UnbindRoute(Route.Value);
		}
	}
	httpRoutes.Empty();
	httpServerModule.StopAllListeners();

	// Same allowlisted editor redirect as the Unity sample (mainnet dashboard rejects localhost).
	static constexpr int32 LocalRedirectPort = 3000;
	FString Host = web3AuthOptions.localRedirectHost.TrimStartAndEnd();
	if (Host.IsEmpty())
	{
		Host = TEXT("web3auth.localtest.me");
	}
	Host.RemoveFromStart(TEXT("https://"));
	Host.RemoveFromStart(TEXT("http://"));
	int32 Slash = INDEX_NONE;
	if (Host.FindChar(TEXT('/'), Slash))
	{
		Host = Host.Left(Slash);
	}

	const int32 Port = LocalRedirectPort;
	// StopAllListeners disables the module. Re-enable it before requesting the router, or a stopped
	// listener is reused and a failed rebind of port 3000 is ignored.
	httpServerModule.StartAllListeners();
	httpRouter = httpServerModule.GetHttpRouter(Port, true);
	if (!httpRouter.IsValid())
	{
		UE_LOG(LogTemp, Error, TEXT("Port %d is already in use. Free it before logging in."), Port);
		return FString();
	}

	if (httpRouter.IsValid()) {
		const FHttpRouteHandle AuthRoute = httpRouter->BindRoute(FHttpPath(TEXT("/auth")), EHttpServerRequestVerbs::VERB_GET,
			FHttpRequestHandler::CreateLambda([this](const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete) {
				return requestAuthCallback(Request, OnComplete);
			}));
		const FHttpRouteHandle CompleteRoute = httpRouter->BindRoute(FHttpPath(TEXT("/complete")), EHttpServerRequestVerbs::VERB_GET,
			FHttpRequestHandler::CreateLambda([this](const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete) {
				return requestCompleteCallback(Request, OnComplete);
			}));
		httpRoutes.Add(TPairInitializer<TSharedPtr<IHttpRouter>, FHttpRouteHandle>(httpRouter, AuthRoute));
		httpRoutes.Add(TPairInitializer<TSharedPtr<IHttpRouter>, FHttpRouteHandle>(httpRouter, CompleteRoute));
	}

	httpServerModule.StartAllListeners();
	return FString::Printf(TEXT("http://%s:%d/complete"), *Host, Port);
}

bool UWeb3Auth::PrepareWalletRedirect(const TSharedPtr<FJsonObject>& Options, FString& OutAllowedOrigin)
{
#if !PLATFORM_ANDROID && !PLATFORM_IOS
	const FString LocalRedirect = startLocalWebServer();
	if (LocalRedirect.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Failed to start the local redirect server"));
		return false;
	}
	FString CompleteRedirect = LocalRedirect.EndsWith(TEXT("/")) ? LocalRedirect : LocalRedirect + TEXT("/");
	FString BaseRedirect = CompleteRedirect;
	BaseRedirect.ReplaceInline(TEXT("/complete/"), TEXT(""));
	this->redirecturl = BaseRedirect;
	if (Options.IsValid())
	{
		Options->SetStringField(TEXT("redirectUrl"), CompleteRedirect);
	}
	OutAllowedOrigin = BaseRedirect.IsEmpty() ? FString(TEXT("*")) : BaseRedirect;
	return true;
#else
	OutAllowedOrigin = web3AuthOptions.redirectUrl.IsEmpty() ? FString(TEXT("*")) : web3AuthOptions.redirectUrl;
	return true;
#endif
}

bool UWeb3Auth::requestAuthCallback(const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete) {
	FString code = Request.QueryParams.FindRef(TEXT("code"));
	if (!code.IsEmpty()) {
		setResultUrl(code);
	}

	TUniquePtr<FHttpServerResponse> response = FHttpServerResponse::Create(TEXT("OK"), TEXT("text/html"));
	OnComplete(MoveTemp(response));

	FHttpServerModule::Get().StopAllListeners();
	for (auto route : httpRoutes) {
		route.Key->UnbindRoute(route.Value);
	}
	httpRoutes.Empty();
	return true;
}

bool UWeb3Auth::requestCompleteCallback(const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete)
{
	FString text = R"html(
		<!DOCTYPE html>
		<html>
		<head>
			<meta charset="utf-8">
			<meta name='viewport' content='width=device-width'>
			<title>Web3Auth</title>
			<link href='https://fonts.googleapis.com/css2?family=DM+Sans:wght@500&display=swap' rel='stylesheet'>
		</head>
		<body style="padding:0;margin:0;font-size:10pt;font-family: 'DM Sans', sans-serif;">
			<div style="display:flex;align-items:center;justify-content:center;height:100vh;display: none;" id="success">
			<div style="text-align:center">
				<h2 style="margin-bottom:0"> Authenticated successfully</h2>
				<p> You can close this tab/window now </p>
			</div>
			</div>
			<div style="display:flex;align-items:center;justify-content:center;height:100vh;display: none;" id="error">
			<div style="text-align:center">
				<h2 style="margin-bottom:0"> Authentication failed</h2>
				<p> Please try again </p>
			</div>
			</div>
			<script>
			if (window.location.hash.trim() == "") {
				document.querySelector("#error").style.display="flex";
			} else {
				fetch(`http://${window.location.host}/auth/?code=${encodeURIComponent(window.location.hash.slice(1))}`).then(function(response) {
					document.querySelector("#success").style.display="flex";
				}).catch(function(error) {
					document.querySelector("#error").style.display="flex";
				});
			}
			</script>
		</body>
		</html>)html";

	TUniquePtr<FHttpServerResponse> response = FHttpServerResponse::Create(*text, TEXT("text/html"));
	OnComplete(MoveTemp(response));
	return true;
}

void UWeb3Auth::setLoginEvent(FOnLogin _event) { loginEvent = _event; }
void UWeb3Auth::setLogoutEvent(FOnLogout _event) { logoutEvent = _event; }
void UWeb3Auth::setMfaEvent(FOnMfaSetup _event) { mfaEvent = _event; }
void UWeb3Auth::setManageMfaEvent(FOnManageMfa _event) { manageMfaEvent = _event; }

#if PLATFORM_IOS
void UWeb3Auth::callBackFromWebAuthenticateIOS(NSString* sResult) {
	if (thiz_instance)
	{
		thiz_instance->setResultUrl(FString(sResult));
	}
}
#endif

FString UWeb3Auth::getPrivKey() {
	const bool bUseSfa = web3AuthOptions.useSFAKey || web3AuthOptions.useCoreKitKey;
	if (bUseSfa)
	{
		return web3AuthResponse.coreKitKey.IsEmpty() ? web3AuthResponse.factorKey : web3AuthResponse.coreKitKey;
	}
	return web3AuthResponse.privKey.IsEmpty() ? web3AuthResponse.factorKey : web3AuthResponse.privKey;
}

FString UWeb3Auth::getEd25519PrivKey() {
	const bool bUseSfa = web3AuthOptions.useSFAKey || web3AuthOptions.useCoreKitKey;
	return bUseSfa ? web3AuthResponse.coreKitEd25519PrivKey : web3AuthResponse.ed25519PrivKey;
}

FUserInfo UWeb3Auth::getUserInfo() {
	if (web3AuthResponse.userInfo.IsEmpty()) {
		return FUserInfo();
	}

	FUserInfo Info = web3AuthResponse.userInfo;
	if (Info.authConnection.IsEmpty()) Info.authConnection = Info.typeOfLogin;
	if (Info.authConnectionId.IsEmpty()) Info.authConnectionId = Info.verifier;
	if (Info.userId.IsEmpty()) Info.userId = Info.verifierId;
	if (Info.idToken.IsEmpty() && authSessionManager)
	{
		Info.idToken = authSessionManager->GetIdToken();
	}
	return Info;
}

FString UWeb3Auth::getAccessToken()
{
	return authSessionManager ? authSessionManager->GetAccessToken() : FString();
}

FString UWeb3Auth::getIdentityToken()
{
	return authSessionManager ? authSessionManager->GetIdToken() : FString();
}

void UWeb3Auth::refreshSession()
{
	pendingAction = TEXT("refresh");
	flowStartSeconds = FPlatformTime::Seconds();
	if (!authSessionManager)
	{
		return;
	}
	FOnCitadelAuthorize Authorized;
	Authorized.BindLambda([this](bool bSuccess, FString Payload)
	{
		if (!bSuccess || !ParseAuthorizedPayload(Payload))
		{
			web3AuthResponse = FWeb3AuthResponse();
			this->sessionId.Empty();
			return;
		}
		(void)loginEvent.ExecuteIfBound(web3AuthResponse);
	});
	authSessionManager->Authorize(Authorized);
}

bool UWeb3Auth::ParseAuthorizedPayload(const FString& Payload)
{
	if (!FJsonObjectConverter::JsonObjectStringToUStruct(Payload, &web3AuthResponse, 0, 0))
	{
		UE_LOG(LogTemp, Error, TEXT("Failed to parse authorized session"));
		return false;
	}
	if (!web3AuthResponse.error.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Authorize session error: %s"), *web3AuthResponse.error);
		return false;
	}
	if (web3AuthResponse.privKey.IsEmpty() && web3AuthResponse.coreKitKey.IsEmpty() && web3AuthResponse.factorKey.IsEmpty())
	{
		UE_LOG(LogTemp, Error, TEXT("Authorized session did not include a private key"));
		return false;
	}
	if (authSessionManager)
	{
		this->sessionId = authSessionManager->GetSessionId();
		web3AuthResponse.sessionId = this->sessionId;
	}
	return true;
}

void UWeb3Auth::HandleAuthorizedPayload(const FString& Payload)
{
	if (!ParseAuthorizedPayload(Payload))
	{
		const FString FailedEvent = pendingAction.Equals(TEXT("enable_mfa"))
			? TEXT("MFA Enablement Failed")
			: TEXT("Connection Failed");
		TrackEvent(FailedEvent, TEXT("error_message"), TEXT("Authorize session failed"));
		if (pendingAction.Equals(TEXT("enable_mfa")))
		{
			(void)mfaEvent.ExecuteIfBound(false);
		}
		return;
	}

	if (pendingAction.Equals(TEXT("enable_mfa")))
	{
		TrackEvent(TEXT("MFA Enablement Completed"));
		(void)mfaEvent.ExecuteIfBound(true);
	}
	else if (pendingAction.Equals(TEXT("login")))
	{
		TrackEvent(TEXT("Connection Completed"), TEXT("auth_connection"), web3AuthResponse.userInfo.authConnection);
	}
	(void)loginEvent.ExecuteIfBound(web3AuthResponse);
}

void UWeb3Auth::AuthorizeStoredSession()
{
	if (!authSessionManager || authSessionManager->GetSessionId().IsEmpty())
	{
		return;
	}
	FOnCitadelAuthorize Authorized;
	Authorized.BindLambda([this](bool bSuccess, FString Payload)
	{
		if (!bSuccess)
		{
			this->sessionId.Empty();
			return;
		}
		HandleAuthorizedPayload(Payload);
	});
	authSessionManager->Authorize(Authorized);
}

void UWeb3Auth::ApplyProjectConfig(const FString& Json)
{
	TSharedPtr<FJsonObject> Root;
	const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Json);
	if (!FJsonSerializer::Deserialize(Reader, Root) || !Root.IsValid())
	{
		UE_LOG(LogTemp, Error, TEXT("Failed to parse project config"));
		return;
	}
	projectConfigJson = Json;
	bProjectConfigLoaded = true;

	double SessionTimeValue = 0;
	if (web3AuthOptions.sessionTime <= 0 && Root->TryGetNumberField(TEXT("sessionTime"), SessionTimeValue) && SessionTimeValue > 0)
	{
		web3AuthOptions.sessionTime = static_cast<int32>(SessionTimeValue);
	}

	double TeamIdValue = 0;
	if (Root->TryGetNumberField(TEXT("teamId"), TeamIdValue))
	{
		projectTeamId = static_cast<int32>(TeamIdValue);
	}

	bool bEnableKeyExport = false;
	if (Root->TryGetBoolField(TEXT("enableKeyExport"), bEnableKeyExport) && !web3AuthOptions.walletServicesConfig.bEnableKeyExportSet)
	{
		web3AuthOptions.walletServicesConfig.enableKeyExport = bEnableKeyExport;
		web3AuthOptions.walletServicesConfig.bEnableKeyExportSet = true;
	}

	Root->TryGetStringField(TEXT("walletConnectProjectId"), walletConnectProjectId);

	const TSharedPtr<FJsonObject>* Whitelist = nullptr;
	if (Root->TryGetObjectField(TEXT("whitelist"), Whitelist) && Whitelist && Whitelist->IsValid())
	{
		const TSharedPtr<FJsonObject>* Signed = nullptr;
		if ((*Whitelist)->TryGetObjectField(TEXT("signed_urls"), Signed) && Signed && Signed->IsValid())
		{
			for (const TPair<FString, TSharedPtr<FJsonValue>>& Pair : (*Signed)->Values)
			{
				FString Value;
				if (Pair.Value.IsValid() && Pair.Value->TryGetString(Value) && !web3AuthOptions.originData.Contains(Pair.Key))
				{
					web3AuthOptions.originData.Add(Pair.Key, Value);
				}
			}
		}
	}

	const TSharedPtr<FJsonObject>* WhiteLabel = nullptr;
	if (Root->TryGetObjectField(TEXT("whitelabel"), WhiteLabel) && WhiteLabel && WhiteLabel->IsValid())
	{
		FWhiteLabelData Parsed;
		if (FJsonObjectConverter::JsonObjectToUStruct((*WhiteLabel).ToSharedRef(), FWhiteLabelData::StaticStruct(), &Parsed, 0, 0))
		{
			web3AuthOptions.whiteLabel = web3AuthOptions.whiteLabel.IsEmpty() ? Parsed : mergeWhiteLabelData(Parsed);
		}
	}

	const TArray<TSharedPtr<FJsonValue>>* Connections = nullptr;
	if (Root->TryGetArrayField(TEXT("embeddedWalletAuth"), Connections) && Connections)
	{
		for (const TSharedPtr<FJsonValue>& Value : *Connections)
		{
			const TSharedPtr<FJsonObject>* ConnectionObject = nullptr;
			if (!Value.IsValid() || !Value->TryGetObject(ConnectionObject) || !ConnectionObject || !ConnectionObject->IsValid())
			{
				continue;
			}
			FAuthConnectionConfig Item;
			(*ConnectionObject)->TryGetStringField(TEXT("authConnectionId"), Item.authConnectionId);
			(*ConnectionObject)->TryGetStringField(TEXT("groupedAuthConnectionId"), Item.groupedAuthConnectionId);
			(*ConnectionObject)->TryGetStringField(TEXT("name"), Item.name);
			(*ConnectionObject)->TryGetStringField(TEXT("description"), Item.description);
			(*ConnectionObject)->TryGetStringField(TEXT("clientId"), Item.clientId);
			FString ConnectionName;
			if ((*ConnectionObject)->TryGetStringField(TEXT("authConnection"), ConnectionName))
			{
				Item.authConnection = AuthConnectionFromString(ConnectionName);
			}
			const bool bAlreadyPresent = web3AuthOptions.authConnectionConfig.ContainsByPredicate([&Item](const FAuthConnectionConfig& Existing)
			{
				return !Item.authConnectionId.IsEmpty() && Existing.authConnectionId == Item.authConnectionId;
			});
			if (!bAlreadyPresent)
			{
				web3AuthOptions.authConnectionConfig.Add(Item);
			}
		}
	}

	const TSharedPtr<FJsonObject>* Mfa = nullptr;
	if ((web3AuthOptions.mfaSettings == FMfaSettings()) && Root->TryGetObjectField(TEXT("mfaSettings"), Mfa) && Mfa && Mfa->IsValid())
	{
		FMfaSettings Parsed;
		if (FJsonObjectConverter::JsonObjectToUStruct((*Mfa).ToSharedRef(), FMfaSettings::StaticStruct(), &Parsed, 0, 0))
		{
			web3AuthOptions.mfaSettings = Parsed;
		}
	}

	projectChains.Reset();
	const TArray<TSharedPtr<FJsonValue>>* Chains = nullptr;
	if (Root->TryGetArrayField(TEXT("chains"), Chains) && Chains)
	{
		for (const TSharedPtr<FJsonValue>& Value : *Chains)
		{
			const TSharedPtr<FJsonObject>* ChainObject = nullptr;
			if (!Value.IsValid() || !Value->TryGetObject(ChainObject) || !ChainObject || !ChainObject->IsValid())
			{
				continue;
			}
			FChainConfig Chain;
			FString Namespace;
			if ((*ChainObject)->TryGetStringField(TEXT("chainNamespace"), Namespace) && Namespace.Equals(TEXT("solana"), ESearchCase::IgnoreCase))
			{
				Chain.chainNamespace = FChainNamespace::SOLANA;
			}
			double Decimals = 18;
			if ((*ChainObject)->TryGetNumberField(TEXT("decimals"), Decimals))
			{
				Chain.decimals = static_cast<int32>(Decimals);
			}
			(*ChainObject)->TryGetStringField(TEXT("blockExplorerUrl"), Chain.blockExplorerUrl);
			(*ChainObject)->TryGetStringField(TEXT("chainId"), Chain.chainId);
			(*ChainObject)->TryGetStringField(TEXT("displayName"), Chain.displayName);
			(*ChainObject)->TryGetStringField(TEXT("logo"), Chain.logo);
			(*ChainObject)->TryGetStringField(TEXT("rpcTarget"), Chain.rpcTarget);
			(*ChainObject)->TryGetStringField(TEXT("ticker"), Chain.ticker);
			(*ChainObject)->TryGetStringField(TEXT("tickerName"), Chain.tickerName);
			projectChains.Add(Chain);
		}
		if (web3AuthOptions.chainConfig.chainId.IsEmpty() && projectChains.Num() > 0)
		{
			web3AuthOptions.chainConfig = projectChains[0];
			if (web3AuthOptions.defaultChainId.IsEmpty())
			{
				web3AuthOptions.defaultChainId = projectChains[0].chainId;
			}
		}
	}

	const TSharedPtr<FJsonObject>* SmartAccounts = nullptr;
	if (Root->TryGetObjectField(TEXT("smartAccounts"), SmartAccounts) && SmartAccounts && SmartAccounts->IsValid())
	{
		smartAccountsJson = SerializeJson((*SmartAccounts).ToSharedRef());
		if (web3AuthOptions.accountAbstractionConfig.IsEmpty())
		{
			web3AuthOptions.accountAbstractionConfig = smartAccountsJson;
			FString WalletScope;
			if ((*SmartAccounts)->TryGetStringField(TEXT("walletScope"), WalletScope) && WalletScope.Equals(TEXT("all"), ESearchCase::IgnoreCase))
			{
				web3AuthOptions.useAAWithExternalWallet = true;
			}
		}
	}

	const TSharedPtr<FJsonObject>* WalletUi = nullptr;
	if (Root->TryGetObjectField(TEXT("walletUiConfig"), WalletUi) && WalletUi && WalletUi->IsValid())
	{
		MergeWalletUi(*WalletUi);
	}
}

void UWeb3Auth::MergeWalletUi(const TSharedPtr<FJsonObject>& WalletUi)
{
	if (!WalletUi.IsValid())
	{
		return;
	}

	TMap<FString, FString>& Theme = web3AuthOptions.walletServicesConfig.whiteLabel.theme;
	auto PutHide = [&Theme, &WalletUi](const TCHAR* ThemeKey, const TCHAR* EnableField)
	{
		if (Theme.Contains(ThemeKey))
		{
			return;
		}
		bool bEnabled = false;
		if (WalletUi->TryGetBoolField(EnableField, bEnabled))
		{
			Theme.Add(ThemeKey, bEnabled ? TEXT("false") : TEXT("true"));
		}
	};

	PutHide(TEXT("hideTokenDisplay"), TEXT("enableTokenDisplay"));
	PutHide(TEXT("hideNftDisplay"), TEXT("enableNftDisplay"));
	PutHide(TEXT("hideTransfers"), TEXT("enableSendButton"));
	PutHide(TEXT("hideTopup"), TEXT("enableBuyButton"));
	PutHide(TEXT("hideReceive"), TEXT("enableReceiveButton"));
	PutHide(TEXT("hideSwap"), TEXT("enableSwapButton"));
	PutHide(TEXT("hideShowAllTokens"), TEXT("enableShowAllTokensButton"));
	PutHide(TEXT("hideWalletConnect"), TEXT("enableWalletConnect"));
	PutHide(TEXT("hideDefiPositionsDisplay"), TEXT("enableDefiPositionsDisplay"));

	if (!Theme.Contains(TEXT("showWidgetButton")))
	{
		bool bShowWidget = false;
		if (WalletUi->TryGetBoolField(TEXT("enablePortfolioWidget"), bShowWidget))
		{
			Theme.Add(TEXT("showWidgetButton"), bShowWidget ? TEXT("true") : TEXT("false"));
		}
	}
	if (!Theme.Contains(TEXT("buttonPosition")))
	{
		FString Position;
		if (WalletUi->TryGetStringField(TEXT("portfolioWidgetPosition"), Position) && !Position.IsEmpty())
		{
			Theme.Add(TEXT("buttonPosition"), Position.ToLower());
		}
	}
	if (!Theme.Contains(TEXT("defaultPortfolio")))
	{
		FString Portfolio;
		if (WalletUi->TryGetStringField(TEXT("defaultPortfolio"), Portfolio) && !Portfolio.IsEmpty())
		{
			Theme.Add(TEXT("defaultPortfolio"), Portfolio.ToLower());
		}
	}

	if (web3AuthOptions.walletServicesConfig.confirmationStrategy == FConfirmationStrategy::DEFAULT)
	{
		bool bConfirm = false;
		if (WalletUi->TryGetBoolField(TEXT("enableConfirmationModal"), bConfirm))
		{
			web3AuthOptions.walletServicesConfig.confirmationStrategy = bConfirm
				? FConfirmationStrategy::MODAL
				: FConfirmationStrategy::AUTO_APPROVE;
		}
	}
}

FWhiteLabelData UWeb3Auth::mergeWhiteLabelData(const FWhiteLabelData& other) const
{
	FWhiteLabelData Merged = web3AuthOptions.whiteLabel;
	if (Merged.appName.IsEmpty()) Merged.appName = other.appName;
	if (Merged.appUrl.IsEmpty()) Merged.appUrl = other.appUrl;
	if (Merged.logoLight.IsEmpty()) Merged.logoLight = other.logoLight;
	if (Merged.logoDark.IsEmpty()) Merged.logoDark = other.logoDark;
	if (Merged.tncLink.IsEmpty()) Merged.tncLink = other.tncLink;
	if (Merged.privacyPolicy.IsEmpty()) Merged.privacyPolicy = other.privacyPolicy;
	if (!Merged.useLogoLoader) Merged.useLogoLoader = other.useLogoLoader;
	for (const TPair<FString, FString>& Pair : other.theme)
	{
		if (!Merged.theme.Contains(Pair.Key))
		{
			Merged.theme.Add(Pair.Key, Pair.Value);
		}
	}
	return Merged;
}
