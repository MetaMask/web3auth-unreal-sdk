// Copyright Epic Games, Inc. All Rights Reserved.

using UnrealBuildTool;
using System.Collections.Generic;

public class Web3AuthUnrealSDKEditorTarget : TargetRules
{
	public Web3AuthUnrealSDKEditorTarget( TargetInfo Target) : base(Target)
	{
		Type = TargetType.Editor;
		DefaultBuildSettings = BuildSettingsVersion.Latest;
		IncludeOrderVersion = EngineIncludeOrderVersion.Latest;
		bOverrideBuildEnvironment = true;
		// Xcode 27 treats a space in Unreal 5.4's string-view literal operators as an error.
		AdditionalCompilerArguments = "-Wno-error=deprecated-literal-operator";
		ExtraModuleNames.AddRange( new string[] { "Web3AuthUnrealSDK" } );
	}
}
