#include "KeyStoreUtils.h"

static const FString Web3AuthSaveSlot = TEXT("Web3AuthDataSlot");

UKeyStoreUtils::UKeyStoreUtils() {
    UWeb3StorageAdapter::StaticClass();
}

UKeyStoreUtils::~UKeyStoreUtils() {}

UWeb3StorageAdapter* UKeyStoreUtils::LoadOrCreate() {
    if (UGameplayStatics::DoesSaveGameExist(Web3AuthSaveSlot, 0)) {
        if (UWeb3StorageAdapter* Loaded = Cast<UWeb3StorageAdapter>(UGameplayStatics::LoadGameFromSlot(Web3AuthSaveSlot, 0))) {
            return Loaded;
        }
    }
    return Cast<UWeb3StorageAdapter>(UGameplayStatics::CreateSaveGameObject(UWeb3StorageAdapter::StaticClass()));
}

void UKeyStoreUtils::Persist(UWeb3StorageAdapter* SaveGameInstance) {
    if (SaveGameInstance) {
        UGameplayStatics::SaveGameToSlot(SaveGameInstance, Web3AuthSaveSlot, 0);
    }
}

void UKeyStoreUtils::SaveSession(const FString& InSessionId, const FString& InAccessToken, const FString& InRefreshToken, const FString& InIdToken, const FString& InRedirectUrl) {
    UWeb3StorageAdapter* SaveGameInstance = Cast<UWeb3StorageAdapter>(UGameplayStatics::CreateSaveGameObject(UWeb3StorageAdapter::StaticClass()));
    if (!SaveGameInstance) {
        return;
    }
    SaveGameInstance->sessionId = InSessionId;
    SaveGameInstance->accessToken = InAccessToken;
    SaveGameInstance->refreshToken = InRefreshToken;
    SaveGameInstance->idToken = InIdToken;
    SaveGameInstance->redirectUrl = InRedirectUrl;
    Persist(SaveGameInstance);
}

void UKeyStoreUtils::UpdateSession(const FString& InSessionId, const FString& InAccessToken, const FString& InRefreshToken, const FString& InIdToken, const FString& InRedirectUrl) {
    UWeb3StorageAdapter* SaveGameInstance = LoadOrCreate();
    if (!SaveGameInstance) {
        return;
    }
    if (!InSessionId.IsEmpty()) {
        SaveGameInstance->sessionId = InSessionId;
    }
    if (!InAccessToken.IsEmpty()) {
        SaveGameInstance->accessToken = InAccessToken;
    }
    if (!InRefreshToken.IsEmpty()) {
        SaveGameInstance->refreshToken = InRefreshToken;
    }
    if (!InIdToken.IsEmpty()) {
        SaveGameInstance->idToken = InIdToken;
    }
    if (!InRedirectUrl.IsEmpty()) {
        SaveGameInstance->redirectUrl = InRedirectUrl;
    }
    Persist(SaveGameInstance);
}

FString UKeyStoreUtils::GetSessionId() {
    UWeb3StorageAdapter* SaveGameInstance = Cast<UWeb3StorageAdapter>(UGameplayStatics::LoadGameFromSlot(Web3AuthSaveSlot, 0));
    return SaveGameInstance ? SaveGameInstance->sessionId : FString();
}

FString UKeyStoreUtils::GetAccessToken() {
    UWeb3StorageAdapter* SaveGameInstance = Cast<UWeb3StorageAdapter>(UGameplayStatics::LoadGameFromSlot(Web3AuthSaveSlot, 0));
    return SaveGameInstance ? SaveGameInstance->accessToken : FString();
}

FString UKeyStoreUtils::GetRefreshToken() {
    UWeb3StorageAdapter* SaveGameInstance = Cast<UWeb3StorageAdapter>(UGameplayStatics::LoadGameFromSlot(Web3AuthSaveSlot, 0));
    return SaveGameInstance ? SaveGameInstance->refreshToken : FString();
}

FString UKeyStoreUtils::GetIdToken() {
    UWeb3StorageAdapter* SaveGameInstance = Cast<UWeb3StorageAdapter>(UGameplayStatics::LoadGameFromSlot(Web3AuthSaveSlot, 0));
    return SaveGameInstance ? SaveGameInstance->idToken : FString();
}

FString UKeyStoreUtils::GetRedirectUrl() {
    UWeb3StorageAdapter* SaveGameInstance = Cast<UWeb3StorageAdapter>(UGameplayStatics::LoadGameFromSlot(Web3AuthSaveSlot, 0));
    return SaveGameInstance ? SaveGameInstance->redirectUrl : FString();
}

void UKeyStoreUtils::Clear() {
    SaveSession(FString(), FString(), FString(), FString(), FString());
}
