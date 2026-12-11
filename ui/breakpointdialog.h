/*
Copyright 2020-2026 Vector 35 Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#pragma once

#include <QDialog>
#include <QLineEdit>
#include <QCheckBox>
#include <QComboBox>
#include <QPushButton>
#include <QDialogButtonBox>
#include <optional>
#include "debuggerapi.h"

using namespace BinaryNinjaDebuggerAPI;

class BreakpointDialog : public QDialog
{
	Q_OBJECT

private:
	DbgRef<DebuggerController> m_controller;
	// The breakpoint being edited, or empty when adding a new one
	std::optional<DebugBreakpoint> m_breakpoint;

	QLineEdit* m_addressEdit;
	QComboBox* m_typeCombo;
	QComboBox* m_sizeCombo;
	QLineEdit* m_conditionEdit;
	QLineEdit* m_skipCountEdit;
	QLineEdit* m_scriptPathEdit;
	QPushButton* m_browseButton;
	QCheckBox* m_backgroundCheck;
	QDialogButtonBox* m_buttonBox;

	void setupUi();
	DebugBreakpointType getType() const;
	size_t getSize() const;
	// The skip count, or empty if the field does not hold a number that fits in 64 bits
	std::optional<uint64_t> getSkipCount() const;
	bool addBreakpoint();

public:
	// Add a new breakpoint, with the fields pre-filled with the given address and type
	BreakpointDialog(QWidget* parent, DbgRef<DebuggerController> controller, uint64_t address, DebugBreakpointType type);
	// Edit an existing breakpoint. Its address, type, and size cannot be changed.
	BreakpointDialog(QWidget* parent, DbgRef<DebuggerController> controller, const DebugBreakpoint& breakpoint);

	// The type to suggest for a new breakpoint at the given address
	static DebugBreakpointType defaultType(DbgRef<DebuggerController> controller, uint64_t address);

	// Asks once per controller whether the scripts of the breakpoints may run, if there are any
	static void confirmScripts(QWidget* parent, DbgRef<DebuggerController> controller);

public Q_SLOTS:
	void accept() override;

private Q_SLOTS:
	void typeChanged();
	void browseScript();
};
