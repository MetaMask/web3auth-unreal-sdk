#pragma once

#include "CoreMinimal.h"
#include "GameFramework/Actor.h"

#include "JsonUtilities.h"

#include "ECCrypto.h"
#include "KeyStoreUtils.h"
#include "Web3AuthApi.h"
#include "AuthSessionManager.h"
#include "Misc/Base64.h"
#include "Dom/JsonValue.h"

#include "Containers/UnrealString.h"
#include "Serialization/JsonReader.h"
#include "Serialization/JsonSerializer.h"

#include "Runtime/Online/HTTPServer/Public/IHttpRouter.h"
#include "HttpServerModule.h"

#if PLATFORM_ANDROID
#include "../../../Launch/Public/Android/AndroidJNI.h"
#include "Android/AndroidApplication.h"
#endif

#include "Web3Auth.generated.h"

UENUM(BlueprintType)
enum class FDisplay : uint8
{
	PAGE,
	POPUP,
	TOUCH,
	WAP
};

UENUM(BlueprintType)
enum class FPrompt : uint8
{
	NONE,
	LOGIN,
	CONSENT,
	SELECT_ACCOUNT
};

/** Auth connection. NONE means the field is omitted from the request. */
UENUM(BlueprintType)
enum class FAuthConnection : uint8
{
	NONE,
	GOOGLE,
	FACEBOOK,
	REDDIT,
	DISCORD,
	TWITCH,
	APPLE,
	LINE,
	GITHUB,
	KAKAO,
	LINKEDIN,
	TWITTER,
	WEIBO,
	WECHAT,
	EMAIL_PASSWORDLESS,
	EMAIL_PASSWORD,
	CUSTOM,
	SMS_PASSWORDLESS,
	FARCASTER
};

UENUM(BlueprintType)
enum class FCurve : uint8
{
    SECP256K1,
    ED25519
};

UENUM(BlueprintType)
enum class FMFALevel : uint8
{
	DEFAULT,
	OPTIONAL,
	MANDATORY,
	NONE
};

UENUM(BlueprintType)
enum class FConfirmationStrategy : uint8
{
	DEFAULT,
	POPUP,
	MODAL,
	AUTO_APPROVE
};

UENUM(BlueprintType)
enum class FNetwork : uint8
{
	MAINNET = 0, TESTNET = 1, CYAN = 2, AQUA = 3, SAPPHIRE_DEVNET = 4, SAPPHIRE_MAINNET = 5
};

UENUM(BlueprintType)
enum class FChainNamespace : uint8
{
    EIP155,
    SOLANA
};

UENUM(BlueprintType)
enum class FBuildEnv : uint8
{
    PRODUCTION,
    STAGING,
	TESTING
};

USTRUCT(BlueprintType)
struct WEB3AUTHSDK_API FExtraLoginOptions
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString domain;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString client_id;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString leeway;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString verifierIdField;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString max_age;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString ui_locales;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FString id_token;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString id_token_hint;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString login_hint;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString acr_values;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString scope;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString audience;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString connection;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString state;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString response_type;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString nonce;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString redirect_uri;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool isVerifierIdCaseSensitive;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FDisplay display;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FPrompt prompt;

	FExtraLoginOptions() {};

	TSharedPtr<FJsonObject> getJsonObject() const {
		TSharedPtr<FJsonObject> output = MakeShareable(new FJsonObject);

		if (!domain.IsEmpty())
			output->SetStringField("domain", domain);

		if (!client_id.IsEmpty())
			output->SetStringField("client_id", client_id);

		if (!leeway.IsEmpty())
			output->SetStringField("leeway", leeway);

		if (!verifierIdField.IsEmpty())
			output->SetStringField("verifierIdField", verifierIdField);

		if (!max_age.IsEmpty())
			output->SetStringField("max_age", max_age);

		if (!ui_locales.IsEmpty())
			output->SetStringField("ui_locales", ui_locales);

        if (!id_token.IsEmpty())
            output->SetStringField("id_token", id_token);

		if (!id_token_hint.IsEmpty())
			output->SetStringField("id_token_hint", id_token_hint);

		if (!login_hint.IsEmpty())
			output->SetStringField("login_hint", login_hint);

		if (!acr_values.IsEmpty())
			output->SetStringField("acr_values", acr_values);

		if (!scope.IsEmpty())
			output->SetStringField("scope", scope);

		if (!audience.IsEmpty())
			output->SetStringField("audience", audience);

		if (!connection.IsEmpty())
			output->SetStringField("connection", connection);

		if (!state.IsEmpty())
			output->SetStringField("state", state);

		if (!response_type.IsEmpty())
			output->SetStringField("response_type", response_type);

		if (!nonce.IsEmpty())
			output->SetStringField("nonce", nonce);

		if (!redirect_uri.IsEmpty())
			output->SetStringField("redirect_uri", redirect_uri);

		if (output->Values.IsEmpty()) {
			return nullptr;
		}

		output->SetStringField(TEXT("flow_type"), TEXT("code"));
		output->SetBoolField("isVerifierIdCaseSensitive", isVerifierIdCaseSensitive);

		switch (display) {
		case FDisplay::PAGE:
			output->SetStringField("display", "page");
			break;
		case FDisplay::POPUP:
			output->SetStringField("display", "popup");
			break;
		case FDisplay::TOUCH:
			output->SetStringField("display", "touch");
			break;
		case FDisplay::WAP:
			output->SetStringField("display", "wap");
			break;
		}

		switch (prompt) {
		case FPrompt::CONSENT:
			output->SetStringField("prompt", "consent");
			break;
		case FPrompt::LOGIN:
			output->SetStringField("prompt", "login");
			break;
		case FPrompt::SELECT_ACCOUNT:
			output->SetStringField("prompt", "select_account");
			break;
		default:
			break;
		}

		return output;
	}

};

USTRUCT(BlueprintType)
struct FAuthConnectionConfig
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString authConnectionId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FAuthConnection authConnection = FAuthConnection::NONE;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString groupedAuthConnectionId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString name;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString description;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString clientId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoHover;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoLight;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoDark;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool mainOption = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool showOnModal = true;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool showOnDesktop = true;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool showOnMobile = true;

	FAuthConnectionConfig() {};
};

/** Legacy login-config entry kept so existing sample Blueprints still compile. */
USTRUCT(BlueprintType)
struct FLoginConfigItem
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString verifier;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString typeOfLogin;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString name;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString description;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString clientId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString verifierSubIdentifier;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoHover;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoLight;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoDark;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool mainOption = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool showOnModal = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool showOnDesktop = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool showOnMobile = false;
};

FORCEINLINE uint32 GetTypeHash(const FLoginConfigItem& Item)
{
	return GetTypeHash(Item.clientId);
}

USTRUCT(BlueprintType)
struct FLoginParams
{
	GENERATED_BODY()

	/** Sample graphs still set this. Mapped to authConnection when that pin is left at NONE. */
	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString loginProvider;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FAuthConnection authConnection = FAuthConnection::NONE;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString authConnectionId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString groupedAuthConnectionId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString dappShare;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FExtraLoginOptions extraLoginOptions;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString appState;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString redirectUrl;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FMFALevel mfaLevel = FMFALevel::OPTIONAL;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FCurve curve = FCurve::SECP256K1;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FString dappUrl;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString loginHint;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString idToken;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString recordId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString loginSource;

	FLoginParams() {};
};


USTRUCT(BlueprintType)
struct FUserInfo
{
	GENERATED_BODY()

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FString email;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString name;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString profileImage;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString aggregateVerifier;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString verifier;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString verifierId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString typeOfLogin;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString authConnection;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString authConnectionId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString groupedAuthConnectionId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString userId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString dappShare;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString idToken;
    
    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FString oAuthIdToken;
	
	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString oAuthAccessToken;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	bool isMfaEnabled;

	FUserInfo() {};

	bool IsEmpty() const {
    		return email.IsEmpty()
    			&& name.IsEmpty()
    			&& profileImage.IsEmpty()
    			&& aggregateVerifier.IsEmpty()
    			&& verifier.IsEmpty()
    			&& verifierId.IsEmpty()
    			&& typeOfLogin.IsEmpty()
    			&& authConnection.IsEmpty()
    			&& authConnectionId.IsEmpty()
    			&& groupedAuthConnectionId.IsEmpty()
    			&& userId.IsEmpty()
    			&& dappShare.IsEmpty()
    			&& idToken.IsEmpty()
    			&& oAuthIdToken.IsEmpty()
    			&& oAuthAccessToken.IsEmpty();
    }

	FString ToString() const {
		return FString::Printf(TEXT("email: %s, name: %s, profileImage: %s, aggregateVerifier: %s, verifier: %s, verifierId: %s, typeOfLogin: %s, dappShare: %s, idToken: %s, oAuthIdToken: %s, oAuthAccessToken: %s, isMfaEnabled: %d"),
			*email, *name, *profileImage, *aggregateVerifier, *verifier, *verifierId, *typeOfLogin, *dappShare, *idToken, *oAuthIdToken, *oAuthAccessToken, isMfaEnabled);
	}
};

USTRUCT(BlueprintType)
struct FChainConfig
{
    GENERATED_BODY()

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FChainNamespace chainNamespace = FChainNamespace::EIP155;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    int32 decimals = 18;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FString blockExplorerUrl;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FString chainId;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FString displayName;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FString logo;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FString rpcTarget;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FString ticker;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    FString tickerName;

    FChainConfig() {};

    void operator= (const FChainConfig& other) {
        chainNamespace = other.chainNamespace;
        decimals = other.decimals;
        blockExplorerUrl = other.blockExplorerUrl;
        chainId = other.chainId;
        displayName = other.displayName;
        logo = other.logo;
        rpcTarget = other.rpcTarget;
        ticker = other.ticker;
        tickerName = other.tickerName;
    }
};

USTRUCT(BlueprintType)
struct FMfaSetting
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	bool enable;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        int32 priority;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        bool mandatory;

	FMfaSetting() {};

	void operator= (const FMfaSetting& other) {
		enable = other.enable;
		priority = other.priority;
		mandatory = other.mandatory;
	}

	bool operator==(const FMfaSetting& other) const
    {
    if (enable == other.enable &&
	    priority == other.priority &&
	    mandatory == other.mandatory) 
		{
			return true;
		}
	return false;
    }
};

USTRUCT(BlueprintType)
struct FMfaSettings
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	FMfaSetting deviceShareFactor;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	FMfaSetting backUpShareFactor;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FMfaSetting socialBackupFactor;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FMfaSetting passwordFactor;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FMfaSetting passkeysFactor;

   UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FMfaSetting authenticatorFactor;

	FMfaSettings() {};

	void operator= (const FMfaSettings& other) {
		deviceShareFactor = other.deviceShareFactor;
		backUpShareFactor = other.backUpShareFactor;
		socialBackupFactor = other.socialBackupFactor;
		passwordFactor = other.passwordFactor;
		passkeysFactor = other.passkeysFactor;
		authenticatorFactor = other.authenticatorFactor;
	}

	bool operator==(const FMfaSettings& other) const
    {
    if (deviceShareFactor == other.deviceShareFactor &&
	    backUpShareFactor == other.backUpShareFactor  &&
	    socialBackupFactor == other.socialBackupFactor &&
	    passwordFactor == other.passwordFactor &&
	    passkeysFactor == other.passkeysFactor &&
	    authenticatorFactor == other.authenticatorFactor)
		{
			return true;
		}
	return false;
    }

};

USTRUCT(BlueprintType)
struct FWalletServicesConfig
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FConfirmationStrategy confirmationStrategy = FConfirmationStrategy::DEFAULT;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FWhiteLabelData whiteLabel;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool enableKeyExport = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool bEnableKeyExportSet = false;

	FWalletServicesConfig() {};
};

USTRUCT(BlueprintType)
struct FWeb3AuthOptions
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString clientId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString redirectUrl;

	/** Filled from buildEnv in setOptions. Prod/staging use /v12 auth and /v7 wallet; testing is unversioned. */
	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString sdkUrl;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FString walletSdkUrl;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString dashboardUrl;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString citadelServerUrl;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString storageServerUrl;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString sessionSocketUrl;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FNetwork network = FNetwork::SAPPHIRE_MAINNET;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FBuildEnv buildEnv = FBuildEnv::PRODUCTION;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FWhiteLabelData whiteLabel;

	/** Sample graphs still set this map. Copied into authConnectionConfig when that array is empty. */
	UPROPERTY(BlueprintReadWrite)
		TMap<FString, FLoginConfigItem> loginConfig;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		TArray<FAuthConnectionConfig> authConnectionConfig;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FChainNamespace chainNamespace = FChainNamespace::EIP155;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        bool useCoreKitKey = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool useSFAKey = false;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	FMfaSettings mfaSettings;

	/** Seconds. 0 means "use the project config value, otherwise 30 days". */
    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        int32 sessionTime = 0;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	FChainConfig chainConfig;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		TMap<FString, FString> originData;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool includeUserDataInToken = true;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString defaultChainId = TEXT("0x1");

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool enableLogging = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString accountAbstractionConfig;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FWalletServicesConfig walletServicesConfig;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString sessionNamespace;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		bool useAAWithExternalWallet = false;

	/** Desktop editor redirect host. Resolves to 127.0.0.1. Port is always 3000, matching the Unity sample. */
	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		// Must match a dashboard allowlisted URL. Mainnet blocks localhost; use localtest.me (resolves to 127.0.0.1).
		FString localRedirectHost = TEXT("web3auth.localtest.me");

	FWeb3AuthOptions() {};

	void operator= (const FWeb3AuthOptions& other) {
		clientId = other.clientId;
		redirectUrl = other.redirectUrl;
		sdkUrl = other.sdkUrl;
		walletSdkUrl = other.walletSdkUrl;
		dashboardUrl = other.dashboardUrl;
		citadelServerUrl = other.citadelServerUrl;
		storageServerUrl = other.storageServerUrl;
		sessionSocketUrl = other.sessionSocketUrl;
		network = other.network;
		buildEnv = other.buildEnv;
		whiteLabel = other.whiteLabel;
		loginConfig = other.loginConfig;
		authConnectionConfig = other.authConnectionConfig;
		chainNamespace = other.chainNamespace;
        useCoreKitKey = other.useCoreKitKey;
		useSFAKey = other.useSFAKey;
        mfaSettings = other.mfaSettings;
        sessionTime = other.sessionTime;
        chainConfig = other.chainConfig;
		originData = other.originData;
		includeUserDataInToken = other.includeUserDataInToken;
		defaultChainId = other.defaultChainId;
		enableLogging = other.enableLogging;
		accountAbstractionConfig = other.accountAbstractionConfig;
		walletServicesConfig = other.walletServicesConfig;
		localRedirectHost = other.localRedirectHost;
		sessionNamespace = other.sessionNamespace;
		useAAWithExternalWallet = other.useAAWithExternalWallet;
	}

};

USTRUCT(BlueprintType)
struct FWeb3AuthResponse
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString privKey;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString ed25519PrivKey;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString error;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString sessionId;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FUserInfo userInfo;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FString coreKitKey;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
        FString coreKitEd25519PrivKey;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString factorKey;

	FWeb3AuthResponse() {};

};
USTRUCT(BlueprintType)
struct FShareMetaData
{
	GENERATED_BODY()

public:
	UPROPERTY(BlueprintReadWrite)
		FString iv;

	UPROPERTY(BlueprintReadWrite)
		FString ephemPublicKey;

	UPROPERTY(BlueprintReadWrite)
		FString ciphertext;

	UPROPERTY(BlueprintReadWrite)
		FString mac;
};


DECLARE_DYNAMIC_DELEGATE_OneParam(FOnLogin, FWeb3AuthResponse, response);
DECLARE_DYNAMIC_DELEGATE(FOnLogout);
DECLARE_DYNAMIC_DELEGATE_OneParam(FOnMfaSetup, bool, response);
DECLARE_DYNAMIC_DELEGATE_OneParam(FOnManageMfa, bool, response);

UCLASS()
class WEB3AUTHSDK_API UWeb3Auth : public UGameInstanceSubsystem
{
	GENERATED_BODY()

	TSharedPtr<IHttpRouter> httpRouter;
	TArray<TPair<TSharedPtr<IHttpRouter>, FHttpRouteHandle>> httpRoutes;
	UPROPERTY(Transient)
	UECCrypto* crypto;
	UPROPERTY(Transient)
	UWeb3AuthApi* web3AuthApi = nullptr;
	UPROPERTY(Transient)
	UAuthSessionManager* authSessionManager;
	UPROPERTY(Transient)
	UKeyStoreUtils* keyStoreUtils;
	UPROPERTY(Transient)
	TArray<FChainConfig> projectChains;

	FWeb3AuthOptions web3AuthOptions;
	FOnLogin loginEvent;
	FOnLogout logoutEvent;
    FOnMfaSetup mfaEvent;
	FOnManageMfa manageMfaEvent;
	FString pendingAction;
	FString projectConfigJson;
	FString walletConnectProjectId;
	FString smartAccountsJson;
	int32 projectTeamId = 0;
	bool bProjectConfigLoaded = false;
	double flowStartSeconds = 0.0;

protected:
    virtual void Initialize(FSubsystemCollectionBase& Collection) override;
    virtual void Deinitialize() override;
public:
	UWeb3Auth();

	UPROPERTY(VisibleAnywhere, BlueprintReadOnly)
	FWeb3AuthResponse web3AuthResponse;

	UPROPERTY(VisibleAnywhere, BlueprintReadOnly)
	FString sessionId = FString();

    UPROPERTY(VisibleAnywhere, BlueprintReadOnly)
    FString redirecturl = FString();

	UFUNCTION(BlueprintCallable)
		void setOptions(FWeb3AuthOptions web3authOptions);

	UFUNCTION(BlueprintCallable)
		void processLogin(FLoginParams loginParams);

	UFUNCTION(BlueprintCallable)
		void processLogout();

	UFUNCTION(BlueprintCallable)
        void enableMFA(FLoginParams loginParams);

	UFUNCTION(BlueprintCallable)
		void manageMFA(FLoginParams loginParams);

    UFUNCTION(BlueprintCallable)
        void launchWalletServices(FChainConfig chainConfig);

	UFUNCTION(BlueprintCallable)
	void request(FChainConfig chainConfig, FString method, TArray<FString> requestParams, FString path = "wallet/request");

	UFUNCTION(BlueprintCallable)
		void setResultUrl(FString code);

	UFUNCTION(BlueprintCallable, Category = "Web3Auth")
		void setLoginEvent(FOnLogin _event);

	UFUNCTION(BlueprintCallable, Category = "Web3Auth")
		void setLogoutEvent(FOnLogout _event);

    UFUNCTION(BlueprintCallable, Category = "Web3Auth")
        void setMfaEvent(FOnMfaSetup _event);

	UFUNCTION(BlueprintCallable, Category = "Web3Auth")
		void setManageMfaEvent(FOnManageMfa _event);

	UFUNCTION(BlueprintCallable, Category = "Web3Auth")
		FString getAccessToken();

	UFUNCTION(BlueprintCallable, Category = "Web3Auth")
		FString getIdentityToken();

	UFUNCTION(BlueprintCallable, Category = "Web3Auth")
		void refreshSession();

	UFUNCTION(BlueprintCallable)
		FString Web3AuthResponseToJsonString(FWeb3AuthResponse response) {
		FString output;
		FJsonObjectConverter::UStructToJsonObjectString(FWeb3AuthResponse::StaticStruct(), &response, output, 0, 0);

		return output;
	}

    UFUNCTION(BlueprintCallable)
    		FString getPrivKey();

    UFUNCTION(BlueprintCallable)
    		FString getEd25519PrivKey();

    UFUNCTION(BlueprintCallable)
    		FUserInfo getUserInfo();

	UFUNCTION(BlueprintCallable)
	static void setSignResponse(const FSignResponse Response);

	UFUNCTION(BlueprintPure)
	static FSignResponse getSignResponse();

    #if PLATFORM_IOS
    static void callBackFromWebAuthenticateIOS(NSString* sResult);
    #endif
private:
	bool bIsRequestResponse;
	static FSignResponse signResponse;

#if PLATFORM_ANDROID
	void CallJniVoidMethod(JNIEnv* Env, const jclass Class, jmethodID Method, ...);
#endif

	FString startLocalWebServer();
	bool PrepareWalletRedirect(const TSharedPtr<FJsonObject>& Options, FString& OutAllowedOrigin);

	bool requestAuthCallback(const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete);
	static bool requestCompleteCallback(const FHttpServerRequest& Request, const FHttpResultCallback& OnComplete);

	void ApplyBuildEnvUrls();
	int32 ResolveSessionTime() const;
	FString ResolveSessionNamespace() const;
	FString ResolveAaProvider() const;
	void LaunchAuthRequest(const FString& Path, FLoginParams LoginParams, bool bHasLoginParams);
	TSharedPtr<FJsonObject> BuildOptionsJson(bool bForManageMfa, bool bIncludeProjectChains) const;
	void OpenHashedUrl(const FString& BaseUrl, const FString& Path, const TSharedRef<FJsonObject>& HashParams);
	bool ParseAuthorizedPayload(const FString& Payload);
	TSharedPtr<FJsonObject> BuildLoginParamsJson(const FLoginParams& LoginParams) const;
	void CreateEncryptedSession(const FString& JsonData, const FString& SessionKey, const FString& AllowedOrigin, FOnCreateSession Callback);
	void OpenExternalUrl(const FString& Url);
	void ApplyProjectConfig(const FString& Json);
	void MergeWalletUi(const TSharedPtr<FJsonObject>& WalletUi);
	void AuthorizeStoredSession();
	void HandleAuthorizedPayload(const FString& Payload);
	FWhiteLabelData mergeWhiteLabelData(const FWhiteLabelData& other) const;
	void TrackEvent(const FString& EventName, const TMap<FString, FString>& Properties = TMap<FString, FString>()) const;
	void TrackEvent(const FString& EventName, const FString& Key, const FString& Value) const;
};
