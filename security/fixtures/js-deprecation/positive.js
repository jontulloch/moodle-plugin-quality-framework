import Registry from 'core/modal_registry';
import Factory from 'core/modal_factory';
import 'core/modal_registry';
import 'core/modal_factory';
require(['core/modal_registry', 'other'], function(registry) {});
define(['other', 'core/modal_factory'], function(other, factory) {});
checkbox.updateSlavesFromMasterState(root, group);
