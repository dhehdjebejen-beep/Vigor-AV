//! Correlate validated constant-pool method owners; text lookalikes do not count.
use super::{JavaAnalysis, MethodReference, detected, xor};

/// Add higher-confidence process-launch evidence only when validated method
/// bytecode actually invokes the owner-qualified constant-pool reference.
pub(super) fn analyze_invocations(
    references: &[MethodReference],
    invoked: &[u16],
    result: &mut JavaAnalysis,
) {
    let process_launch = references.iter().find(|reference| {
        invoked.contains(&reference.constant_index)
            && ((reference.owner
                == xor(&[
                    48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
                ])
                && reference.name == xor(&[63, 34, 63, 57]))
                || (reference.owner
                    == xor(&[
                        48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 10, 40, 53, 57, 63, 41, 41, 24,
                        47, 51, 54, 62, 63, 40,
                    ])
                    && reference.name == "start"))
    });
    if let Some(reference) = process_launch {
        detected(
            result,
            "bytecode_process_launch",
            20,
            reference.offset,
            "Validated method bytecode invokes an owner-qualified process-launch API; the call is static evidence and was not executed",
        );
    }
}

pub(super) fn analyze(references: &[MethodReference], result: &mut JavaAnalysis) {
    let find = |owner: &[u8], name: &[u8]| {
        let owner = xor(owner);
        let name = xor(name);
        references
            .iter()
            .find(|r| r.owner == owner && r.name == name)
    };
    let deserialize = find(
        &[
            48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9, 46,
            40, 63, 59, 55,
        ],
        &[40, 63, 59, 62, 21, 56, 48, 63, 57, 46],
    );
    let transform = find(
        &[
            57, 53, 55, 117, 41, 47, 52, 117, 53, 40, 61, 117, 59, 42, 59, 57, 50, 63, 117, 34, 59,
            54, 59, 52, 117, 51, 52, 46, 63, 40, 52, 59, 54, 117, 34, 41, 54, 46, 57, 117, 46, 40,
            59, 34, 117, 14, 63, 55, 42, 54, 59, 46, 63, 41, 19, 55, 42, 54,
        ],
        &[52, 63, 45, 14, 40, 59, 52, 41, 60, 53, 40, 55, 63, 40],
    );
    let transform_alt = find(
        &[
            57, 53, 55, 117, 41, 47, 52, 117, 53, 40, 61, 117, 59, 42, 59, 57, 50, 63, 117, 34, 59,
            54, 59, 52, 117, 51, 52, 46, 63, 40, 52, 59, 54, 117, 34, 41, 54, 46, 57, 117, 46, 40,
            59, 34, 117, 14, 63, 55, 42, 54, 59, 46, 63, 41, 19, 55, 42, 54,
        ],
        &[
            61, 63, 46, 21, 47, 46, 42, 47, 46, 10, 40, 53, 42, 63, 40, 46, 51, 63, 41,
        ],
    );
    let decode = find(
        &[
            48, 59, 44, 59, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110, 126, 30, 63, 57,
            53, 62, 63, 40,
        ],
        &[62, 63, 57, 53, 62, 63],
    );
    let define = find(
        &[
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40,
        ],
        &[62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41],
    );
    let invoke = find(
        &[
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63, 46,
            50, 53, 62,
        ],
        &[51, 52, 44, 53, 49, 63],
    );
    let lookup = find(
        &[
            48, 59, 44, 59, 34, 117, 52, 59, 55, 51, 52, 61, 117, 19, 52, 51, 46, 51, 59, 54, 25,
            53, 52, 46, 63, 34, 46,
        ],
        &[54, 53, 53, 49, 47, 42],
    );
    let lookup_alt = find(
        &[
            48, 59, 44, 59, 34, 117, 52, 59, 55, 51, 52, 61, 117, 25, 53, 52, 46, 63, 34, 46,
        ],
        &[54, 53, 53, 49, 47, 42],
    );
    let process_builder = find(
        &[
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 10, 40, 53, 57, 63, 41, 41, 24, 47, 51, 54,
            62, 63, 40,
        ],
        &[41, 46, 59, 40, 46],
    );
    let runtime_exec = find(
        &[
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
        ],
        &[63, 34, 63, 57],
    );
    let remote_loader = find(
        &[
            48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 25, 54, 59, 41, 41, 22, 53, 59, 62,
            63, 40,
        ],
        &[102, 51, 52, 51, 46, 100],
    );
    let remote_stream = find(
        &[48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22],
        &[53, 42, 63, 52, 9, 46, 40, 63, 59, 55],
    );
    let object_stream = &[
        48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9, 46, 40,
        63, 59, 55,
    ];
    let object_construct = find(object_stream, &[102, 51, 52, 51, 46, 100]);
    let read_unshared = find(
        object_stream,
        &[40, 63, 59, 62, 15, 52, 41, 50, 59, 40, 63, 62],
    );
    if let (Some(source), Some(_), Some(_)) = (
        remote_stream,
        object_construct,
        deserialize.or(read_unshared),
    ) {
        detected(
            result,
            "remote_object_deserialization",
            35,
            source.offset,
            "Remote URL streaming coexists with object-input stream construction and object decoding; this is a capability correlation, not proof of data flow or exploitation",
        );
    }
    let remote_class_loader = find(
        &[
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40,
        ],
        &[62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41],
    );
    let reflection_invoke = find(
        &[
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63, 46,
            50, 53, 62,
        ],
        &[51, 52, 44, 53, 49, 63],
    );
    let commons_transformer = find(
        &[
            53, 40, 61, 117, 59, 42, 59, 57, 50, 63, 117, 57, 53, 55, 55, 53, 52, 41, 117, 57, 53,
            54, 54, 63, 57, 46, 51, 53, 52, 41, 117, 60, 47, 52, 57, 46, 53, 40, 41, 117, 19, 52,
            44, 53, 49, 63, 40, 14, 40, 59, 52, 41, 60, 53, 40, 55, 63, 40,
        ],
        &[46, 40, 59, 52, 41, 60, 53, 40, 55],
    );
    let chained_transformer = find(
        &[
            53, 40, 61, 117, 59, 42, 59, 57, 50, 63, 117, 57, 53, 55, 55, 53, 52, 41, 117, 57, 53,
            54, 54, 63, 57, 46, 51, 53, 52, 41, 117, 60, 47, 52, 57, 46, 53, 40, 41, 117, 25, 50,
            59, 51, 52, 63, 62, 14, 40, 59, 52, 41, 60, 53, 40, 55, 63, 40,
        ],
        &[46, 40, 59, 52, 41, 60, 53, 40, 55],
    );
    let file_copy = references.iter().find(|r| {
        r.owner
            == crate::masked!([
                48, 59, 44, 59, 117, 52, 51, 53, 117, 60, 51, 54, 63, 117, 28, 51, 54, 63, 41
            ])
            && r.name == crate::masked!([57, 53, 42, 35])
    });
    let native_load = references.iter().find(|r| {
        r.owner
            == crate::masked!([
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 9, 35, 41, 46, 63, 55
            ])
            && r.name == crate::masked!([54, 53, 59, 62])
    });
    if let (Some(source), Some(_), Some(_)) = (remote_stream, file_copy, native_load) {
        detected(
            result,
            "remote_native_library",
            35,
            source.offset,
            "Remote stream access, filesystem copying and absolute-path native-library loading references coexist in the class",
        );
    }
    let xml_decoder = &[
        48, 59, 44, 59, 117, 56, 63, 59, 52, 41, 117, 2, 23, 22, 30, 63, 57, 53, 62, 63, 40,
    ];
    let script_eval = references.iter().find(|r| {
        r.owner
            == crate::masked!([
                48, 59, 44, 59, 34, 117, 41, 57, 40, 51, 42, 46, 117, 9, 57, 40, 51, 42, 46, 31,
                52, 61, 51, 52, 63
            ])
            && r.name == "eval"
    });
    let stream_reader = references.iter().find(|r| {
        r.owner
            == crate::masked!([
                48, 59, 44, 59, 117, 51, 53, 117, 19, 52, 42, 47, 46, 9, 46, 40, 63, 59, 55, 8, 63,
                59, 62, 63, 40
            ])
            && r.name == "<init>"
    });
    if let (Some(source), Some(_), Some(_)) = (remote_stream, stream_reader, script_eval) {
        detected(
            result,
            "remote_script_evaluation",
            35,
            source.offset,
            "Remote URL streaming, a character-stream reader and script evaluation references coexist; this is a capability correlation, not proof of data flow",
        );
    }
    let xml_construct = find(xml_decoder, &[102, 51, 52, 51, 46, 100]);
    let xml_read = find(xml_decoder, &[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]);
    if let (Some(source), Some(_), Some(_)) = (remote_stream, xml_construct, xml_read) {
        detected(
            result,
            "remote_xml_deserialization",
            35,
            source.offset,
            "Remote URL streaming coexists with JavaBeans XML decoder construction and object decoding; this is a static capability correlation, not proof of data flow",
        );
    }
    let execution = process_builder.or(runtime_exec);
    let class_loading = remote_loader.or(define);
    if let (Some(source), Some(_)) = (deserialize, transform.or(transform_alt)) {
        detected(
            result,
            "deserialization_transform_chain",
            35,
            source.offset,
            "Object deserialization and an internal bytecode-backed transformation gadget occur in the same class",
        );
    }
    if let (Some(source), Some(_)) = (deserialize, commons_transformer.or(chained_transformer)) {
        detected(
            result,
            "commons_deserialization_gadget",
            35,
            source.offset,
            "Object deserialization co-occurs with an owner-qualified Commons Collections transformer gadget reference",
        );
    }
    if let (Some(source), Some(_), Some(_)) = (decode, define, invoke) {
        detected(
            result,
            "encoded_class_loading",
            30,
            source.offset,
            "Encoded-byte decoding, runtime class definition and reflective invocation form a staged-loading capability",
        );
    }
    if let (Some(source), Some(_), Some(_)) = (deserialize, execution, class_loading) {
        detected(
            result,
            "deserialization_execution_chain",
            35,
            source.offset,
            "Object deserialization, process execution and dynamic class-loading references coexist in the class",
        );
    }
    if let (Some(source), Some(_), Some(_)) =
        (remote_stream, remote_class_loader, reflection_invoke)
    {
        detected(
            result,
            "remote_class_loading_chain",
            30,
            source.offset,
            "A remote URL stream, runtime class definition and reflective invocation form a staged class-loading capability",
        );
    }
    if let Some(source) = lookup.or(lookup_alt)
        && result
            .findings
            .iter()
            .any(|f| f.rule_id == "java.remote_naming_endpoint")
        && (define.is_some() || deserialize.is_some())
    {
        detected(
            result,
            "remote_naming_execution_chain",
            30,
            source.offset,
            "Remote naming-service lookup accompanies runtime class definition or object deserialization",
        );
    }
}
