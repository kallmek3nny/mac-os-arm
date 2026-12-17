# The batch printer never saves a Ghidra database. Keep ambiguous local
# names distinct during printing without changing Ghidra's persistent hash.
file(READ "${INPUT}" source)
set(needle [=[throw RecovError("Unable to find unique hash for varnode");]=])
set(replacement [=[{
    if (vn->isConstant() || vn->isPersist() || vn->isInput() || vn->isAddrTied())
      throw RecovError("Unable to find unique hash for varnode");
    // Bit 63 lies outside the packed DynamicHash fields. The creation index
    // is unique within this Funcdata and has no meaning between runs.
    uint8 localId = (uint8(1) << 63) | vn->getCreateIndex();
    Symbol *temporary = localmap->addDynamicSymbol("",high->getType(),vn->getUsePoint(*this),localId);
    vn->setSymbolEntry(temporary->getFirstWholeMap());
    warningHeader("Ambiguous local data-flow hash, using print-only variable identities");
    return;
  }]=])
string(REPLACE "${needle}" "${replacement}" patched "${source}")
if(patched STREQUAL source)
    message(FATAL_ERROR "Unsupported Ghidra buildDynamicSymbol implementation")
endif()
file(WRITE "${OUTPUT}" "${patched}")
