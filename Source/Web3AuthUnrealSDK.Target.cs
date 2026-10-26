// Copyright Epic Games, Inc. All Rights Reserved.

using UnrealBuildTool;
using System.Collections.Generic;

public class Web3AuthUnrealSDKTarget : TargetRules
{
	public Web3AuthUnrealSDKTarget( TargetInfo Target) : base(Target)
	{
		Type = TargetType.Game;
		DefaultBuildSettings = BuildSettingsVersion.Latest;
		IncludeOrderVersion = EngineIncludeOrderVersion.Latest;
		bOverrideBuildEnvironment = true;
		// Xcode 27 treats a space in Unreal 5.4's string-view literal operators as an error.
		AdditionalCompilerArguments = "-Wno-error=deprecated-literal-operator";
		ExtraModuleNames.AddRange( new string[] { "Web3AuthUnrealSDK" } );
	}
}
