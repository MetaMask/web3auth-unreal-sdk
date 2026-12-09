#include "AuthSessionManager.h"

#include "HttpModule.h"
#include "Interfaces/IHttpResponse.h"
#include "Serialization/JsonReader.h"
#include "Serialization/JsonSerializer.h"

struct FCitadelRefreshState
{
	bool bInFlight = false;
	TArray<FOnCitadelAuthorize> Waiters;
};

namespace
{
	const TCHAR* SessionsPath = TEXT("/v1/auth/session");
	const TCHAR* LogoutPath = TEXT("/v1/auth/logout");

	FString TrimTrailingSlash(FString Url)
	{
		while (Url.EndsWith(TEXT("/")))
		{
			Url.LeftChopInline(1);
		}
		return Url;
	}

	FString JsonString(const TSharedRef<FJsonObject>& Object)
	{
		FString Out;
		TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&Out);
		FJsonSerializer::Serialize(Object, Writer);
		return Out;
	}
}

FString UAuthSessionManager::Strip0x(const FString& Hex)
{
	if (Hex.StartsWith(TEXT("0x"), ESearchCase::IgnoreCase))
	{
		return Hex.Mid(2);
	}
	return Hex;
}

bool UAuthSessionManager::IsHexString(const FString& Value)
{
	const FString Hex = Strip0x(Value);
	if (Hex.IsEmpty())
	{
		return false;
	}
	for (const TCHAR Char : Hex)
	{
		if (!FChar::IsHexDigit(Char))
		{
			return false;
		}
	}
	return true;
}

FString UAuthSessionManager::PadSessionHex(const FString& Hex)
{
	FString Out = Strip0x(Hex).ToLower();
	if (Out.Len() > 64)
	{
		Out = Out.Left(64);
	}
	while (Out.Len() < 64)
	{
		Out = TEXT("0") + Out;
	}
	return Out;
}

FString UAuthSessionManager::NormalizeSessionId(const FString& Hex)
{
	return TEXT("0x") + PadSessionHex(Hex);
}

void UAuthSessionManager::Configure(const FString& InCitadelServerUrl, UECCrypto* InCrypto, UKeyStoreUtils* InKeyStore)
{
	CitadelServerUrl = TrimTrailingSlash(InCitadelServerUrl);
	Crypto = InCrypto;
	KeyStore = InKeyStore;
}

bool UAuthSessionManager::SetTokens(const FString& InSessionId, const FString& InAccessToken, const FString& InRefreshToken, const FString& InIdToken)
{
	if (!KeyStore)
	{
		return false;
	}

	FString StoredSessionId;
	if (!InSessionId.IsEmpty())
	{
		if (!IsHexString(InSessionId))
		{
			UE_LOG(LogTemp, Error, TEXT("Citadel sessionId must be hex"));
			return false;
		}
		StoredSessionId = NormalizeSessionId(InSessionId);
	}

	if (!InAccessToken.IsEmpty())
	{
		MemoryAccessToken = InAccessToken;
	}

	KeyStore->UpdateSession(StoredSessionId, InAccessToken, InRefreshToken, InIdToken, FString());
	return true;
}

FString UAuthSessionManager::GetAccessToken() const
{
	if (!MemoryAccessToken.IsEmpty())
	{
		return MemoryAccessToken;
	}
	return KeyStore ? KeyStore->GetAccessToken() : FString();
}

FString UAuthSessionManager::GetRefreshToken() const
{
	return KeyStore ? KeyStore->GetRefreshToken() : FString();
}

FString UAuthSessionManager::GetIdToken() const
{
	return KeyStore ? KeyStore->GetIdToken() : FString();
}

FString UAuthSessionManager::GetSessionId() const
{
	return KeyStore ? KeyStore->GetSessionId() : FString();
}

void UAuthSessionManager::ClearSession()
{
	MemoryAccessToken.Empty();
	MemorySessionData.Empty();
	if (KeyStore)
	{
		const FString Redirect = KeyStore->GetRedirectUrl();
		KeyStore->Clear();
		if (!Redirect.IsEmpty())
		{
			KeyStore->UpdateSession(FString(), FString(), FString(), FString(), Redirect);
		}
	}
}

void UAuthSessionManager::BeginDestroy()
{
	delete RefreshState;
	RefreshState = nullptr;
	Super::BeginDestroy();
}

FCitadelRefreshState& UAuthSessionManager::GetRefreshState()
{
	if (!RefreshState)
	{
		RefreshState = new FCitadelRefreshState();
	}
	return *RefreshState;
}

void UAuthSessionManager::Authorize(FOnCitadelAuthorize Callback)
{
	const FString SessionId = GetSessionId();
	const FString AccessToken = GetAccessToken();
	const FString RefreshToken = GetRefreshToken();
	if (SessionId.IsEmpty() || (AccessToken.IsEmpty() && RefreshToken.IsEmpty()))
	{
		Callback.ExecuteIfBound(false, FString());
		return;
	}

	FOnCitadelAuthorize RefreshDone;
	RefreshDone.BindLambda([this, Callback, SessionId](bool bSuccess, FString SessionData)
	{
		if (!bSuccess || SessionData.IsEmpty())
		{
			ClearSession();
			Callback.ExecuteIfBound(false, FString());
			return;
		}

		FString Plain;
		if (!DecryptSessionData(SessionId, SessionData, Plain))
		{
			ClearSession();
			Callback.ExecuteIfBound(false, FString());
			return;
		}
		Callback.ExecuteIfBound(true, Plain);
	});
	EnsureRefresh(false, RefreshDone);
}

void UAuthSessionManager::Logout(FOnCitadelLogout Callback)
{
	const FString AccessToken = GetAccessToken();
	const FString RefreshToken = GetRefreshToken();
	auto Finish = [this, Callback]()
	{
		ClearSession();
		Callback.ExecuteIfBound();
	};

	if (CitadelServerUrl.IsEmpty() || (AccessToken.IsEmpty() && RefreshToken.IsEmpty()))
	{
		Finish();
		return;
	}

	TSharedPtr<FJsonObject> Body = MakeShared<FJsonObject>();
	if (!RefreshToken.IsEmpty())
	{
		Body->SetStringField(TEXT("refresh_token"), RefreshToken);
	}

	TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Request = FHttpModule::Get().CreateRequest();
	Request->SetVerb(TEXT("POST"));
	Request->SetURL(CitadelServerUrl + LogoutPath);
	Request->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
	if (!AccessToken.IsEmpty())
	{
		Request->SetHeader(TEXT("Authorization"), TEXT("Bearer ") + AccessToken);
	}
	Request->SetContentAsString(JsonString(Body.ToSharedRef()));
	Request->OnProcessRequestComplete().BindLambda([Finish](FHttpRequestPtr, FHttpResponsePtr, bool)
	{
		Finish();
	});
	Request->ProcessRequest();
}

void UAuthSessionManager::EnsureRefresh(bool bSkipIfFresh, FOnCitadelAuthorize Callback)
{
	if (bSkipIfFresh)
	{
		const FString Stored = KeyStore ? KeyStore->GetAccessToken() : FString();
		if (!Stored.IsEmpty() && Stored != MemoryAccessToken && !MemorySessionData.IsEmpty())
		{
			MemoryAccessToken = Stored;
			Callback.ExecuteIfBound(true, MemorySessionData);
			return;
		}
	}

	FCitadelRefreshState& State = GetRefreshState();
	State.Waiters.Add(Callback);
	if (State.bInFlight)
	{
		return;
	}
	State.bInFlight = true;

	FOnCitadelAuthorize RefreshDone;
	RefreshDone.BindLambda([this](bool bSuccess, FString SessionData)
	{
		FinishRefresh(bSuccess, SessionData);
	});
	PerformRefresh(RefreshDone);
}

void UAuthSessionManager::FinishRefresh(bool bSuccess, const FString& SessionData)
{
	FCitadelRefreshState& State = GetRefreshState();
	State.bInFlight = false;
	TArray<FOnCitadelAuthorize> Waiters = MoveTemp(State.Waiters);
	State.Waiters.Reset();
	for (FOnCitadelAuthorize& Waiter : Waiters)
	{
		Waiter.ExecuteIfBound(bSuccess, SessionData);
	}
}

void UAuthSessionManager::PerformRefresh(FOnCitadelAuthorize Callback)
{
	const FString AccessToken = GetAccessToken();
	const FString RefreshToken = GetRefreshToken();
	if (CitadelServerUrl.IsEmpty() || (AccessToken.IsEmpty() && RefreshToken.IsEmpty()))
	{
		Callback.ExecuteIfBound(false, FString());
		return;
	}

	TSharedPtr<FJsonObject> Body = MakeShared<FJsonObject>();
	if (!RefreshToken.IsEmpty())
	{
		Body->SetStringField(TEXT("refresh_token"), RefreshToken);
	}

	TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Request = FHttpModule::Get().CreateRequest();
	Request->SetVerb(TEXT("POST"));
	Request->SetURL(CitadelServerUrl + SessionsPath);
	Request->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
	if (!AccessToken.IsEmpty())
	{
		Request->SetHeader(TEXT("Authorization"), TEXT("Bearer ") + AccessToken);
	}
	Request->SetContentAsString(JsonString(Body.ToSharedRef()));
	Request->OnProcessRequestComplete().BindLambda([this, Callback](FHttpRequestPtr, FHttpResponsePtr Response, bool bConnected)
	{
		const int32 StatusCode = Response.IsValid() ? Response->GetResponseCode() : 0;
		if (!bConnected || !Response.IsValid() || StatusCode < 200 || StatusCode >= 300)
		{
			Callback.ExecuteIfBound(false, FString());
			return;
		}

		TSharedPtr<FJsonObject> Json;
		const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(Response->GetContentAsString());
		if (!FJsonSerializer::Deserialize(Reader, Json) || !Json.IsValid())
		{
			Callback.ExecuteIfBound(false, FString());
			return;
		}

		FString NewAccess;
		FString NewRefresh;
		FString SessionData;
		Json->TryGetStringField(TEXT("access_token"), NewAccess);
		Json->TryGetStringField(TEXT("refresh_token"), NewRefresh);
		if (!Json->TryGetStringField(TEXT("session_data"), SessionData))
		{
			const TSharedPtr<FJsonObject>* SessionObject = nullptr;
			if (Json->TryGetObjectField(TEXT("session_data"), SessionObject) && SessionObject && SessionObject->IsValid())
			{
				SessionData = JsonString((*SessionObject).ToSharedRef());
			}
		}

		if (!NewAccess.IsEmpty())
		{
			MemoryAccessToken = NewAccess;
			if (KeyStore)
			{
				KeyStore->UpdateSession(FString(), NewAccess, FString(), FString(), FString());
			}
		}
		if (!NewRefresh.IsEmpty() && KeyStore)
		{
			KeyStore->UpdateSession(FString(), FString(), NewRefresh, FString(), FString());
		}
		if (SessionData.IsEmpty())
		{
			Callback.ExecuteIfBound(false, FString());
			return;
		}
		MemorySessionData = SessionData;
		Callback.ExecuteIfBound(true, SessionData);
	});
	Request->ProcessRequest();
}

bool UAuthSessionManager::DecryptSessionData(const FString& SessionId, const FString& EncryptedJson, FString& OutPlain) const
{
	if (!Crypto)
	{
		return false;
	}

	TSharedPtr<FJsonObject> Json;
	const TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(EncryptedJson);
	if (!FJsonSerializer::Deserialize(Reader, Json) || !Json.IsValid())
	{
		return false;
	}

	FString Ciphertext;
	FString EphemPublicKey;
	FString Iv;
	FString Mac;
	if (!Json->TryGetStringField(TEXT("ciphertext"), Ciphertext)
		|| !Json->TryGetStringField(TEXT("ephemPublicKey"), EphemPublicKey)
		|| !Json->TryGetStringField(TEXT("iv"), Iv)
		|| !Json->TryGetStringField(TEXT("mac"), Mac))
	{
		return false;
	}

	const FString PrivateKey = Strip0x(SessionId);
	OutPlain = Crypto->decrypt(Ciphertext, PrivateKey, EphemPublicKey, Iv, Mac);
	if (OutPlain.IsEmpty() || OutPlain.Contains(TEXT("Bad MAC")))
	{
		OutPlain.Empty();
		return false;
	}
	return true;
}
