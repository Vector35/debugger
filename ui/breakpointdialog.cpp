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

#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QMessageBox>
#include <QRegularExpressionValidator>
#include <QVBoxLayout>
#include "breakpointdialog.h"
#include "binaryninjaapi.h"
#include "theme.h"

using namespace BinaryNinja;
using namespace BinaryNinjaDebuggerAPI;

BreakpointDialog::BreakpointDialog(
	QWidget* parent, DbgRef<DebuggerController> controller, uint64_t address, DebugBreakpointType type) :
	QDialog(parent), m_controller(controller)
{
	setWindowTitle("Add Breakpoint");
	setupUi();

	m_addressEdit->setText(QString("0x%1").arg(address, 0, 16));
	m_typeCombo->setCurrentIndex(m_typeCombo->findData(static_cast<int>(type)));
	typeChanged();
}


BreakpointDialog::BreakpointDialog(
	QWidget* parent, DbgRef<DebuggerController> controller, const DebugBreakpoint& breakpoint) :
	QDialog(parent), m_controller(controller), m_breakpoint(breakpoint)
{
	setWindowTitle("Edit Breakpoint");
	setupUi();

	m_addressEdit->setText(QString("0x%1").arg(breakpoint.address, 0, 16));
	m_typeCombo->setCurrentIndex(m_typeCombo->findData(static_cast<int>(breakpoint.type)));
	m_sizeCombo->setCurrentText(QString::number(breakpoint.size));
	m_conditionEdit->setText(QString::fromStdString(breakpoint.condition));
	m_scriptPathEdit->setText(QString::fromStdString(breakpoint.scriptPath));
	m_backgroundCheck->setChecked(breakpoint.scriptInBackground);
	m_skipCountEdit->setText(QString::number(breakpoint.skipCount));

	m_addressEdit->setEnabled(false);
	m_typeCombo->setEnabled(false);
	typeChanged();
	m_conditionEdit->setFocus();
}


void BreakpointDialog::setupUi()
{
	setModal(true);
	setMinimumWidth(450);

	QFormLayout* formLayout = new QFormLayout();
	formLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

	m_addressEdit = new QLineEdit();
	formLayout->addRow("Address:", m_addressEdit);

	m_typeCombo = new QComboBox();
	m_typeCombo->addItem("Software", static_cast<int>(SoftwareBreakpoint));
	m_typeCombo->addItem("Hardware Execute", static_cast<int>(HardwareExecuteBreakpoint));
	m_typeCombo->addItem("Hardware Read", static_cast<int>(HardwareReadBreakpoint));
	m_typeCombo->addItem("Hardware Write", static_cast<int>(HardwareWriteBreakpoint));
	m_typeCombo->addItem("Hardware Access (Read/Write)", static_cast<int>(HardwareAccessBreakpoint));
	formLayout->addRow("Type:", m_typeCombo);

	m_sizeCombo = new QComboBox();
	m_sizeCombo->setEditable(true);
	m_sizeCombo->addItems({"1", "2", "4", "8"});
	formLayout->addRow("Size:", m_sizeCombo);

	m_conditionEdit = new QLineEdit();
	m_conditionEdit->setPlaceholderText("e.g., rax == 0x1234");
	formLayout->addRow("Condition:", m_conditionEdit);

	// Not a QSpinBox, which cannot hold a 64-bit value
	m_skipCountEdit = new QLineEdit("0");
	m_skipCountEdit->setValidator(new QRegularExpressionValidator(QRegularExpression("[0-9]*"), m_skipCountEdit));
	m_skipCountEdit->setToolTip("The number of hits to ignore each time the target starts");
	formLayout->addRow("Skip Hits:", m_skipCountEdit);

	QHBoxLayout* scriptLayout = new QHBoxLayout();
	m_scriptPathEdit = new QLineEdit();
	m_scriptPathEdit->setPlaceholderText("Path to a Python file");
	m_scriptPathEdit->setToolTip("Runs each time the breakpoint is hit. \"return False\" keeps the target running, "
		"and print() writes to the Log.");
	m_browseButton = new QPushButton("Browse...");
	m_browseButton->setAutoDefault(false);
	scriptLayout->addWidget(m_scriptPathEdit);
	scriptLayout->addWidget(m_browseButton);
	formLayout->addRow("Python Script:", scriptLayout);

	m_backgroundCheck = new QCheckBox("Run script in background");
	m_backgroundCheck->setToolTip("The breakpoint does not wait for the script to finish");
	formLayout->addRow("", m_backgroundCheck);
#ifdef DEMO_EDITION
	// The free edition has no Python, so it cannot run the script
	formLayout->setRowVisible(scriptLayout, false);
	formLayout->setRowVisible(m_backgroundCheck, false);
#endif

	m_buttonBox = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);

	QVBoxLayout* mainLayout = new QVBoxLayout();
	mainLayout->addLayout(formLayout);

	mainLayout->addWidget(m_buttonBox);
	setLayout(mainLayout);

	connect(m_buttonBox, &QDialogButtonBox::accepted, this, &BreakpointDialog::accept);
	connect(m_buttonBox, &QDialogButtonBox::rejected, this, &QDialog::reject);
	connect(m_typeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &BreakpointDialog::typeChanged);
	connect(m_browseButton, &QPushButton::clicked, this, &BreakpointDialog::browseScript);
}


DebugBreakpointType BreakpointDialog::defaultType(DbgRef<DebuggerController> controller, uint64_t address)
{
	// Outside of a function, it is most likely data to watch
	auto data = controller->GetData();
	if (data && data->GetAnalysisFunctionsContainingAddress(address).empty())
		return HardwareReadBreakpoint;

	return SoftwareBreakpoint;
}


// The free edition has no Python, so it cannot run the scripts of a database from another edition and never asks
void BreakpointDialog::confirmScripts(QWidget* parent, DbgRef<DebuggerController> controller)
{
#ifndef DEMO_EDITION
	if (controller->AreBreakpointScriptsApproved())
		return;

	QStringList locations;
	for (const auto& bp : controller->GetBreakpoints())
	{
		if (!bp.scriptPath.empty())
		{
			locations.append(QString("%1 + 0x%2: %3").arg(QString::fromStdString(bp.module))
				.arg(bp.offset, 0, 16).arg(QString::fromStdString(bp.scriptPath)));
		}
	}
	if (locations.isEmpty())
		return;

	QMessageBox box(QMessageBox::Warning, "Run Breakpoint Scripts?",
		"These breakpoints have scripts, which run Python code on your computer when the breakpoints are hit. Only "
		"allow them if you trust the scripts.\n\nThe scripts are allowed until this file is closed.",
		QMessageBox::Yes | QMessageBox::No, parent);
	box.setDetailedText(locations.join("\n"));
	box.setButtonText(QMessageBox::Yes, "Allow Scripts");
	box.setButtonText(QMessageBox::No, "Don't Allow");
	box.setDefaultButton(QMessageBox::No);
	controller->SetBreakpointScriptsApproved(box.exec() == QMessageBox::Yes);
#endif
}


DebugBreakpointType BreakpointDialog::getType() const
{
	return static_cast<DebugBreakpointType>(m_typeCombo->currentData().toInt());
}


size_t BreakpointDialog::getSize() const
{
	bool ok;
	size_t size = m_sizeCombo->currentText().toULongLong(&ok);
	return ok ? size : 0;
}


std::optional<uint64_t> BreakpointDialog::getSkipCount() const
{
	const QString text = m_skipCountEdit->text();
	if (text.isEmpty())
		return 0;

	bool ok;
	const uint64_t skipCount = text.toULongLong(&ok);
	if (!ok)
		return std::nullopt;
	return skipCount;
}


void BreakpointDialog::typeChanged()
{
	const DebugBreakpointType type = getType();
	const bool isWatchpoint = (type != SoftwareBreakpoint) && (type != HardwareExecuteBreakpoint);

	if (!isWatchpoint)
		m_sizeCombo->setCurrentText("1");
	m_sizeCombo->setEnabled(isWatchpoint && !m_breakpoint);

	// The debugger finds the breakpoint that was hit by the instruction pointer, so it never evaluates these for
	// a watchpoint
	m_conditionEdit->setEnabled(!isWatchpoint);
	m_skipCountEdit->setEnabled(!isWatchpoint);
	m_scriptPathEdit->setEnabled(!isWatchpoint);
	m_browseButton->setEnabled(!isWatchpoint);
	m_backgroundCheck->setEnabled(!isWatchpoint);
}


void BreakpointDialog::browseScript()
{
	QString path = QFileDialog::getOpenFileName(
		this, "Select Python Script", m_scriptPathEdit->text(), "Python Files (*.py);;All Files (*)");
	if (!path.isEmpty())
		m_scriptPathEdit->setText(path);
}


bool BreakpointDialog::addBreakpoint()
{
	auto data = m_controller->GetData();
	uint64_t address = 0;
	std::string errorString;
	if (!BinaryView::ParseExpression(data, m_addressEdit->text().trimmed().toStdString(), address,
			data->GetStart(), errorString))
	{
		QMessageBox::warning(this, "Invalid Address", QString::fromStdString(errorString));
		return false;
	}

	const DebugBreakpointType type = getType();
	const size_t size = getSize();
	if (size == 0 || (size & (size - 1)) != 0 || size > 8)
	{
		QMessageBox::warning(this, "Invalid Size", "Watchpoint size must be 1, 2, 4, or 8 bytes.");
		return false;
	}

	const std::string condition = m_conditionEdit->isEnabled() ? m_conditionEdit->text().trimmed().toStdString() : "";
	const std::string scriptPath =
		m_scriptPathEdit->isEnabled() ? m_scriptPathEdit->text().trimmed().toStdString() : "";
	const uint64_t skipCount = m_skipCountEdit->isEnabled() ? *getSkipCount() : 0;
	const bool background = m_backgroundCheck->isEnabled() && m_backgroundCheck->isChecked();

	// Use the absolute address when connected, and module+offset otherwise so that it survives ASLR
	const bool isConnected = m_controller->IsConnected();
	const ModuleNameAndOffset location = isConnected ? m_controller->AbsoluteAddressToRelative(address) :
		ModuleNameAndOffset {m_controller->GetInputFile(), address - m_controller->GetViewFileSegmentsStart()};
	for (const auto& bp : m_controller->GetBreakpoints())
	{
		if (bp.module == location.module && bp.offset == location.offset && bp.type == type && bp.size == size)
		{
			QMessageBox::warning(this, "Breakpoint Exists",
				"This breakpoint already exists. Use Edit Breakpoint to change it.");
			return false;
		}
	}

	bool added;
	if (type == SoftwareBreakpoint)
	{
		if (isConnected)
			m_controller->AddBreakpoint(address);
		else
			m_controller->AddBreakpoint(location);
		added = m_controller->ContainsBreakpoint(location);
	}
	else
	{
		added = isConnected ? m_controller->AddHardwareBreakpoint(address, type, size) :
			m_controller->AddHardwareBreakpoint(location, type, size);
	}

	if (!added)
	{
		QMessageBox::warning(this, "Failed to Add Breakpoint",
			type == SoftwareBreakpoint ?
				"Failed to add the breakpoint. There may already be a hardware breakpoint at this address." :
				"Failed to add the hardware breakpoint. The target may not support it, or all hardware breakpoint "
				"slots may be in use.");
		return false;
	}

	bool optionsSet = true;
	if (!condition.empty())
		optionsSet &= m_controller->SetBreakpointCondition(location, condition);
	if (!scriptPath.empty())
		optionsSet &= m_controller->SetBreakpointScriptPath(location, scriptPath);
	if (background)
		optionsSet &= m_controller->SetBreakpointScriptInBackground(location, true);
	if (skipCount != 0)
		optionsSet &= m_controller->SetBreakpointSkipCount(location, skipCount);
	if (!optionsSet)
	{
		QMessageBox::warning(this, "Failed to Set Options",
			"The breakpoint was added, but its condition, skip count, or script could not be set. This happens when "
			"there is a hardware breakpoint at the same address.");
	}
	return true;
}


void BreakpointDialog::accept()
{
	if (!getSkipCount())
	{
		QMessageBox::warning(this, "Invalid Skip Count", "The number of hits to skip is too large.");
		return;
	}

	bool scriptSet = false;
	if (m_breakpoint)
	{
		const ModuleNameAndOffset location = {m_breakpoint->module, m_breakpoint->offset};
		const std::string condition = m_conditionEdit->text().trimmed().toStdString();
		const std::string scriptPath = m_scriptPathEdit->text().trimmed().toStdString();
		scriptSet = !scriptPath.empty() && scriptPath != m_breakpoint->scriptPath;
		bool updated = true;
		if (condition != m_breakpoint->condition)
			updated &= m_controller->SetBreakpointCondition(location, condition);
		if (scriptPath != m_breakpoint->scriptPath)
			updated &= m_controller->SetBreakpointScriptPath(location, scriptPath);
		const bool background = m_backgroundCheck->isChecked();
		if (m_backgroundCheck->isEnabled() && background != m_breakpoint->scriptInBackground)
			updated &= m_controller->SetBreakpointScriptInBackground(location, background);
		const uint64_t skipCount = *getSkipCount();
		if (m_skipCountEdit->isEnabled() && skipCount != m_breakpoint->skipCount)
			updated &= m_controller->SetBreakpointSkipCount(location, skipCount);
		if (!updated)
		{
			QMessageBox::warning(this, "Failed to Edit Breakpoint",
				"Failed to update the breakpoint. It may have been removed.");
			return;
		}
	}
	else if (!addBreakpoint())
	{
		return;
	}
	else
	{
		scriptSet = m_scriptPathEdit->isEnabled() && !m_scriptPathEdit->text().trimmed().isEmpty();
	}

	// A script that is set while debugging would otherwise be skipped without a word
	if (scriptSet && m_controller->IsConnected())
		confirmScripts(this, m_controller);

	QDialog::accept();
}
